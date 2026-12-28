"""Unit tests for SRE Incident Dojo (stdlib only, no Docker execution required)."""

from __future__ import annotations

import ast
import concurrent.futures
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

DOJO_ROOT = Path(__file__).resolve().parent.parent
if str(DOJO_ROOT) not in sys.path:
    sys.path.insert(0, str(DOJO_ROOT))

import dojo  # noqa: E402

ALLOWED_IMAGES = {
    "nginx:1.27-alpine",
    "python:3.12-alpine",
    "prom/prometheus:v2.55.1",
    "postgres:16-alpine",
    "prom/alertmanager:v0.35.1",
}

ALLOWED_APK_PACKAGES = {
    "07": {"postgresql16-client"},
    "08": {"postgresql16-client"},
    "09": {"openssl"},
}

LF_REQUIRED_SUFFIXES = {".sh", ".conf", ".yml", ".yaml", ".py", ".sql", ".md"}


def _validate_yaml_subset(path: Path) -> list[str]:
    errors: list[str] = []
    raw = path.read_bytes()
    if b"\r\n" in raw:
        errors.append(f"{path}: contains CRLF line endings")
    text = raw.decode("utf-8")
    top_keys: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if "\t" in line:
            errors.append(f"{path}:{lineno}: tab character found in YAML")
        indent = len(line) - len(line.lstrip(" "))
        if indent % 2 != 0 and not line.lstrip().startswith("-"):
            errors.append(f"{path}:{lineno}: odd indentation ({indent})")
        if indent == 0 and ":" in line and not line.startswith("-"):
            key = line.split(":", 1)[0].strip()
            if key in top_keys:
                errors.append(f"{path}:{lineno}: duplicate top-level key '{key}'")
            top_keys.append(key)
        stripped = line.strip()
        if stripped.count("[") != stripped.count("]"):
            errors.append(f"{path}:{lineno}: unbalanced brackets")
        if stripped.count("{") != stripped.count("}"):
            errors.append(f"{path}:{lineno}: unbalanced braces")
    return errors


class TestCatalogIntegrity(unittest.TestCase):
    def test_ten_incidents_with_unique_loopback_ports(self) -> None:
        self.assertEqual(
            [s.id for s in dojo.INCIDENTS],
            ["01", "02", "03", "04", "05", "06", "07", "08", "09", "10"],
        )
        all_ports: list[str] = []
        for idx, spec in enumerate(dojo.INCIDENTS, start=1):
            self.assertEqual(spec.project_name, f"sre-dojo-{idx:02d}")
            self.assertTrue(spec.ports)
            for p in spec.ports:
                self.assertTrue(p.startswith("127.0.0.1:"), f"Non-loopback port: {p}")
                all_ports.append(p)
        self.assertEqual(len(all_ports), len(set(all_ports)), "Duplicate ports detected")
        expected_primary = {f"127.0.0.1:{18100 + i}" for i in range(1, 11)}
        self.assertTrue(expected_primary.issubset(set(all_ports)))
        self.assertIn("127.0.0.1:18113", all_ports)
        self.assertIn("127.0.0.1:18120", all_ports)

    def test_templates_yaml_dockerfiles_and_line_endings(self) -> None:
        for spec in dojo.INCIDENTS:
            broken_dir, fixed_dir, _ = dojo.incident_paths(spec)
            self.assertTrue(broken_dir.is_dir(), f"Missing {broken_dir}")
            self.assertTrue(fixed_dir.is_dir(), f"Missing {fixed_dir}")

            compose_path = broken_dir / "compose.yaml"
            dockerfile_path = broken_dir / "Dockerfile"
            self.assertTrue(compose_path.is_file(), f"Missing {compose_path}")
            self.assertTrue(dockerfile_path.is_file(), f"Missing {dockerfile_path}")

            # Validate YAML files in broken and fixed
            for yml in list(broken_dir.rglob("*.yaml")) + list(broken_dir.rglob("*.yml")) + list(
                fixed_dir.rglob("*.yaml")
            ) + list(fixed_dir.rglob("*.yml")):
                self.assertEqual(_validate_yaml_subset(yml), [], f"Invalid YAML in {yml}")

            # Verify compose project name, loopback-only port bindings, and allowed images
            for candidate_compose in (compose_path, fixed_dir / "compose.yaml"):
                if not candidate_compose.is_file():
                    continue
                content = candidate_compose.read_text(encoding="utf-8")
                self.assertIn(f"name: {spec.project_name}", content)
                self.assertIn("services:", content)
                for port in spec.ports:
                    self.assertIn(f'"{port}:', content, f"Port {port} missing in {candidate_compose}")
                # Ensure no non-127.0.0.1 host port mappings exist
                in_ports = False
                for line in content.splitlines():
                    stripped = line.strip()
                    if stripped == "ports:":
                        in_ports = True
                        continue
                    if in_ports:
                        if stripped.startswith("- "):
                            mapping = stripped[2:].strip().strip('"').strip("'")
                            self.assertTrue(
                                mapping.startswith("127.0.0.1:"),
                                f"Port binding must be loopback-only in {candidate_compose}: {mapping}",
                            )
                        elif stripped and not stripped.startswith("#"):
                            in_ports = False
                for m in re.finditer(r"^\s*image:\s*(\S+)", content, flags=re.MULTILINE):
                    self.assertIn(m.group(1), ALLOWED_IMAGES, f"Disallowed image in {candidate_compose}")
                # Postgres labs (07, 08) must NOT declare top-level named volumes so init.sql always re-runs cleanly
                if spec.id in {"07", "08"}:
                    self.assertIsNone(
                        re.search(r"^volumes:\s*$", content, flags=re.MULTILINE),
                        f"Named volumes not allowed in Postgres lab {candidate_compose}",
                    )

            # Verify all Dockerfiles use allowed base images, zero pip install, and only approved apk packages
            dockerfiles = [p for p in broken_dir.iterdir() if p.is_file() and p.name.startswith("Dockerfile")]
            self.assertIn(dockerfile_path, dockerfiles)
            allowed_apk = ALLOWED_APK_PACKAGES.get(spec.id, set())
            for df_path in dockerfiles:
                df_text = df_path.read_text(encoding="utf-8")
                self.assertNotIn("pip install", df_text.lower(), f"pip install forbidden in {df_path}")
                apk_matches = re.findall(r"apk\s+add\s+([^\n&\\]+)", df_text)
                if not allowed_apk:
                    self.assertEqual(apk_matches, [], f"apk add forbidden in {df_path}")
                else:
                    for match in apk_matches:
                        tokens = match.strip().split()
                        self.assertIn("--no-cache", tokens, f"apk add must use --no-cache in {df_path}")
                        pkgs = {t for t in tokens if not t.startswith("-")}
                        self.assertTrue(
                            pkgs.issubset(allowed_apk),
                            f"Unexpected apk packages {pkgs} in {df_path} (allowed={allowed_apk})",
                        )
                from_matches = re.findall(r"^FROM\s+(\S+)", df_text, flags=re.MULTILINE)
                self.assertTrue(from_matches, f"Missing FROM in {df_path}")
                for img in from_matches:
                    self.assertIn(img, ALLOWED_IMAGES, f"Disallowed base image {img} in {df_path}")

            # Verify every fixed/ file corresponds to a broken/ file and differs
            fixed_files = [p for p in fixed_dir.rglob("*") if p.is_file()]
            self.assertTrue(fixed_files, f"No files in {fixed_dir}")
            for fpath in fixed_files:
                rel = fpath.relative_to(fixed_dir)
                bpath = broken_dir / rel
                self.assertTrue(bpath.is_file(), f"Fixed file {rel} missing in broken/")
                self.assertNotEqual(
                    bpath.read_bytes(),
                    fpath.read_bytes(),
                    f"Fixed file {rel} must differ from broken/",
                )

            # Verify server.py parses cleanly and imports stdlib only
            for py_file in broken_dir.rglob("*.py"):
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".")[0]
                            self.assertIn(top, sys.stdlib_module_names, f"Non-stdlib import {top} in {py_file}")
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        top = node.module.split(".")[0]
                        self.assertIn(top, sys.stdlib_module_names, f"Non-stdlib import {top} in {py_file}")

    def test_unix_lf_line_endings_across_project(self) -> None:
        for path in DOJO_ROOT.rglob("*"):
            if not path.is_file():
                continue
            if {".git", "__pycache__", ".state", "workspace"}.intersection(path.parts):
                continue
            if (
                path.suffix in LF_REQUIRED_SUFFIXES
                or path.name.startswith("Dockerfile")
                or path.name in {".gitignore", "LICENSE"}
            ):
                raw = path.read_bytes()
                self.assertNotIn(b"\r\n", raw, f"CRLF found in {path}")

    def test_hints_and_solutions_non_empty(self) -> None:
        for spec in dojo.INCIDENTS:
            self.assertEqual(set(spec.hints.keys()), {1, 2, 3})
            self.assertEqual(len({spec.hints[1], spec.hints[2], spec.hints[3]}), 3)
            for lvl in (1, 2, 3):
                self.assertTrue(spec.hints[lvl].strip())
            for field in ("root_cause", "exact_fix", "verification_commands", "prevention_lesson"):
                self.assertTrue(spec.solution[field].strip(), f"Empty solution.{field} on {spec.id}")

    def test_resolve_incident_aliases(self) -> None:
        self.assertEqual(dojo.resolve_incident("1").id, "01")
        self.assertEqual(dojo.resolve_incident("01").id, "01")
        self.assertEqual(dojo.resolve_incident("01-nginx-502").id, "01")
        self.assertEqual(dojo.resolve_incident("sre-dojo-06").id, "06")
        self.assertEqual(dojo.resolve_incident("7").id, "07")
        self.assertEqual(dojo.resolve_incident("08-postgres-slow-query-index").id, "08")
        self.assertEqual(dojo.resolve_incident("sre-dojo-10").id, "10")
        with self.assertRaises(ValueError):
            dojo.resolve_incident("99")


class TestWorkspaceOperations(unittest.TestCase):
    def test_reset_and_apply_fix_in_temp_copy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_incidents = Path(tmp) / "incidents"
            shutil.copytree(dojo.INCIDENTS_DIR, tmp_incidents, ignore=shutil.ignore_patterns("workspace"))

            for spec in dojo.INCIDENTS:
                broken_dir, fixed_dir, workspace_dir = dojo.incident_paths(spec, tmp_incidents)

                # Initial start copy
                ws = dojo.copy_broken_to_workspace(spec, incidents_dir=tmp_incidents)
                self.assertEqual(ws, workspace_dir)
                self.assertTrue((ws / "compose.yaml").is_file())

                # Dirty workspace + stray file -> reset restores cleanly
                stray = ws / "STRAY_FILE.txt"
                stray.write_text("dirty", encoding="utf-8")
                (ws / "compose.yaml").write_text("corrupted", encoding="utf-8")

                dojo.reset_workspace(spec, incidents_dir=tmp_incidents)
                self.assertFalse(stray.exists())
                self.assertEqual(
                    (ws / "compose.yaml").read_bytes(),
                    (broken_dir / "compose.yaml").read_bytes(),
                )

                # Apply fixed overlay
                ws_fixed, copied = dojo.apply_fixed_overlay(spec, incidents_dir=tmp_incidents)
                self.assertTrue(copied)
                for rel_str in copied:
                    self.assertEqual(
                        (ws_fixed / rel_str).read_bytes(),
                        (fixed_dir / rel_str).read_bytes(),
                    )

    def test_atomic_progress_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / ".state" / "progress.json"
            dojo.record_started("01", state_file=state_file)
            elapsed_fail = dojo.record_verification("01", passed=False, state_file=state_file)
            self.assertIsNone(elapsed_fail)
            prog = dojo.load_progress(state_file=state_file)
            self.assertFalse(prog["incidents"]["01"].get("solved", False))
            self.assertEqual(prog["incidents"]["01"]["attempts"], 1)

            elapsed_ok = dojo.record_verification("01", passed=True, state_file=state_file)
            self.assertIsNotNone(elapsed_ok)
            self.assertGreaterEqual(elapsed_ok, 0.0)
            prog = dojo.load_progress(state_file=state_file)
            self.assertTrue(prog["incidents"]["01"]["solved"])
            self.assertEqual(prog["incidents"]["01"]["attempts"], 2)


class TestVerifiers(unittest.TestCase):
    @staticmethod
    def _no_sleep(_seconds: float) -> None:
        return None

    def test_verify_01_broken_vs_fixed(self) -> None:
        def broken_http(_method: str, _url: str, **_kwargs: object) -> dojo.HttpResponse:
            return dojo.HttpResponse(502, "<html>502 Bad Gateway</html>", {})

        report_broken = dojo.verify_01(http_fn=broken_http, sleep_fn=self._no_sleep)
        self.assertFalse(report_broken.passed)

        def fixed_http(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if url.endswith("/healthz"):
                return dojo.HttpResponse(200, json.dumps({"status": "ok"}), {})
            if url.endswith("/api/orders"):
                return dojo.HttpResponse(200, json.dumps({"orders": [{"id": "ORD-101"}]}), {})
            return dojo.HttpResponse(404, "{}", {})

        report_fixed = dojo.verify_01(http_fn=fixed_http, sleep_fn=self._no_sleep)
        self.assertTrue(report_fixed.passed)

    def test_verify_02_broken_anticheat_and_fixed(self) -> None:
        def crashloop_inspect(_name: str) -> dict:
            return {
                "State": {"Running": False, "Restarting": True, "Status": "restarting"},
                "HostConfig": {"ReadonlyRootfs": True, "CapDrop": ["ALL"]},
                "Config": {"User": "10001:10001"},
            }

        def dead_http(_method: str, _url: str, **_kwargs: object) -> dojo.HttpResponse:
            return dojo.HttpResponse(0, "", {}, error="Connection refused")

        self.assertFalse(
            dojo.verify_02(http_fn=dead_http, inspect_fn=crashloop_inspect, sleep_fn=self._no_sleep).passed
        )

        # Working HTTP mock
        items: list[dict] = []

        def working_http(method: str, url: str, json_body: dict | None = None, **_kwargs: object) -> dojo.HttpResponse:
            if url.endswith("/healthz"):
                return dojo.HttpResponse(200, json.dumps({"status": "ok"}), {})
            if url.endswith("/items") and method == "POST":
                items.append({"id": len(items) + 1, "name": (json_body or {}).get("name", "")})
                return dojo.HttpResponse(200, json.dumps({"status": "created"}), {})
            if url.endswith("/items") and method == "GET":
                return dojo.HttpResponse(200, json.dumps({"items": items}), {})
            return dojo.HttpResponse(404, "{}", {})

        # Anti-cheat: read_only disabled MUST FAIL even when HTTP succeeds
        def cheated_readonly_inspect(_name: str) -> dict:
            return {
                "State": {"Running": True, "Restarting": False, "Status": "running"},
                "HostConfig": {"ReadonlyRootfs": False, "CapDrop": ["ALL"]},
                "Config": {"User": "10001:10001"},
            }

        report_cheat_ro = dojo.verify_02(
            http_fn=working_http, inspect_fn=cheated_readonly_inspect, sleep_fn=self._no_sleep
        )
        self.assertFalse(report_cheat_ro.passed)

        # Anti-cheat: root user MUST FAIL
        def cheated_root_inspect(_name: str) -> dict:
            return {
                "State": {"Running": True, "Restarting": False, "Status": "running"},
                "HostConfig": {"ReadonlyRootfs": True, "CapDrop": ["ALL"]},
                "Config": {"User": "0:0"},
            }

        report_cheat_root = dojo.verify_02(
            http_fn=working_http, inspect_fn=cheated_root_inspect, sleep_fn=self._no_sleep
        )
        self.assertFalse(report_cheat_root.passed)

        # Properly hardened + working HTTP -> PASS
        def hardened_inspect(_name: str) -> dict:
            return {
                "State": {"Running": True, "Restarting": False, "Status": "running"},
                "HostConfig": {"ReadonlyRootfs": True, "CapDrop": ["ALL"]},
                "Config": {"User": "10001:10001"},
            }

        report_fixed = dojo.verify_02(
            http_fn=working_http, inspect_fn=hardened_inspect, sleep_fn=self._no_sleep
        )
        self.assertTrue(report_fixed.passed)

    def test_verify_03_broken_and_retry_to_fixed(self) -> None:
        def broken_http(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if "/api/v1/targets" in url:
                return dojo.HttpResponse(
                    200,
                    json.dumps(
                        {
                            "status": "success",
                            "data": {
                                "activeTargets": [
                                    {
                                        "labels": {"job": "orders-app"},
                                        "health": "down",
                                        "scrapeUrl": "http://orders-app:9090/metricz",
                                        "lastError": "connection refused",
                                    }
                                ]
                            },
                        }
                    ),
                    {},
                )
            if "/api/v1/query" in url:
                return dojo.HttpResponse(
                    200,
                    json.dumps({"status": "success", "data": {"result": []}}),
                    {},
                )
            return dojo.HttpResponse(200, "{}", {})

        self.assertFalse(
            dojo.verify_03(http_fn=broken_http, sleep_fn=self._no_sleep, max_wait_s=2.0).passed
        )

        calls = {"targets": 0}

        def fixed_after_retry(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if "/api/v1/targets" in url:
                calls["targets"] += 1
                health = "unknown" if calls["targets"] == 1 else "up"
                return dojo.HttpResponse(
                    200,
                    json.dumps(
                        {
                            "status": "success",
                            "data": {
                                "activeTargets": [
                                    {
                                        "labels": {"job": "orders-app"},
                                        "health": health,
                                        "scrapeUrl": "http://orders-app:8080/metrics",
                                        "lastError": "",
                                    }
                                ]
                            },
                        }
                    ),
                    {},
                )
            if "/api/v1/query" in url:
                result = [] if calls["targets"] == 1 else [{"metric": {}, "value": [123456, "2"]}]
                return dojo.HttpResponse(
                    200,
                    json.dumps({"status": "success", "data": {"result": result}}),
                    {},
                )
            return dojo.HttpResponse(200, "{}", {})

        report_ok = dojo.verify_03(http_fn=fixed_after_retry, sleep_fn=self._no_sleep, max_wait_s=4.0)
        self.assertTrue(report_ok.passed)
        self.assertEqual(calls["targets"], 2)

    def test_verify_04_broken_partial_and_fixed(self) -> None:
        def broken_http(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if url.endswith("/api/secure"):
                return dojo.HttpResponse(403, json.dumps({"error": "insecure_transport"}), {})
            if url.endswith("/healthz"):
                return dojo.HttpResponse(200, json.dumps({"status": "healthy"}), {})
            return dojo.HttpResponse(404, "{}", {})

        def unhealthy_inspect(_name: str) -> dict:
            return {
                "State": {
                    "Running": True,
                    "Health": {"Status": "unhealthy", "Log": [{"Output": "HTTP Error 404"}]},
                }
            }

        self.assertFalse(
            dojo.verify_04(
                http_fn=broken_http, inspect_fn=unhealthy_inspect, sleep_fn=self._no_sleep, max_wait_s=2.0
            ).passed
        )

        def fixed_http(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if url.endswith("/api/secure"):
                return dojo.HttpResponse(200, json.dumps({"tls_terminated_at_proxy": True}), {})
            if url.endswith("/healthz"):
                return dojo.HttpResponse(200, json.dumps({"status": "healthy"}), {})
            return dojo.HttpResponse(404, "{}", {})

        # Partial fix (header fixed, healthcheck still unhealthy) -> MUST FAIL
        self.assertFalse(
            dojo.verify_04(
                http_fn=fixed_http, inspect_fn=unhealthy_inspect, sleep_fn=self._no_sleep, max_wait_s=2.0
            ).passed
        )

        # Full fix (starting -> healthy) -> PASS
        inspect_calls = {"n": 0}

        def healthy_inspect(_name: str) -> dict:
            inspect_calls["n"] += 1
            status = "starting" if inspect_calls["n"] == 1 else "healthy"
            return {"State": {"Running": True, "Health": {"Status": status, "Log": []}}}

        self.assertTrue(
            dojo.verify_04(
                http_fn=fixed_http, inspect_fn=healthy_inspect, sleep_fn=self._no_sleep, max_wait_s=4.0
            ).passed
        )

    def test_verify_05_broken_vs_fixed(self) -> None:
        counter = {"n": 0}

        def broken_http(method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if url.endswith("/healthz"):
                return dojo.HttpResponse(200, json.dumps({"status": "ok"}), {})
            if method == "POST" and url.endswith("/events"):
                counter["n"] += 1
                if counter["n"] > 1:
                    return dojo.HttpResponse(500, json.dumps({"detail": "database is locked"}), {})
                return dojo.HttpResponse(201, json.dumps({"id": 1}), {})
            if url.endswith("/stats"):
                return dojo.HttpResponse(
                    200, json.dumps({"journal_mode": "delete", "busy_timeout_ms": 1, "events_count": 1}), {}
                )
            return dojo.HttpResponse(404, "{}", {})

        self.assertFalse(dojo.verify_05(http_fn=broken_http, sleep_fn=self._no_sleep).passed)

        def fixed_http(method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if url.endswith("/healthz"):
                return dojo.HttpResponse(200, json.dumps({"status": "ok"}), {})
            if method == "POST" and url.endswith("/events"):
                return dojo.HttpResponse(201, json.dumps({"id": 1, "status": "created"}), {})
            if url.endswith("/stats"):
                return dojo.HttpResponse(
                    200, json.dumps({"journal_mode": "wal", "busy_timeout_ms": 5000, "events_count": 12}), {}
                )
            return dojo.HttpResponse(404, "{}", {})

        self.assertTrue(dojo.verify_05(http_fn=fixed_http, sleep_fn=self._no_sleep).passed)

    def test_verify_06_broken_vs_fixed(self) -> None:
        def broken_http(method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if method == "GET" and url.endswith("/pedidos/1001"):
                return dojo.HttpResponse(500, json.dumps({"detail": "ValueError: Unknown status EM_SEPARACAO"}), {})
            if method == "POST" and url.endswith("/pedidos/1002/status"):
                return dojo.HttpResponse(200, json.dumps({"id": 1002, "status": "EM_SEPARACAO"}), {})
            if method == "GET" and url.endswith("/pedidos/1002"):
                return dojo.HttpResponse(500, json.dumps({"detail": "ValueError: Unknown status EM_SEPARACAO"}), {})
            return dojo.HttpResponse(404, "{}", {})

        self.assertFalse(dojo.verify_06(http_fn=broken_http, sleep_fn=self._no_sleep).passed)

        def fixed_http(method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if method == "GET" and url.endswith("/pedidos/1001"):
                return dojo.HttpResponse(
                    200, json.dumps({"id": 1001, "status": "EM_SEPARACAO", "app_version": "v1.1"}), {}
                )
            if method == "POST" and url.endswith("/pedidos/1002/status"):
                return dojo.HttpResponse(400, json.dumps({"error": "status_disabled_by_feature_flag"}), {})
            if method == "GET" and url.endswith("/pedidos/1002"):
                return dojo.HttpResponse(
                    200, json.dumps({"id": 1002, "status": "PAGO", "app_version": "v1.1"}), {}
                )
            return dojo.HttpResponse(404, "{}", {})

        self.assertTrue(dojo.verify_06(http_fn=fixed_http, sleep_fn=self._no_sleep).passed)

    def test_verify_07_broken_transient_and_fixed(self) -> None:
        auth_calls = {"readyz": 0}

        def broken_auth_http(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if url.endswith("/readyz"):
                auth_calls["readyz"] += 1
                return dojo.HttpResponse(
                    503,
                    json.dumps(
                        {
                            "status": "not_ready",
                            "database": "error",
                            "error": 'psql: error: FATAL: role "orders_admin" does not exist',
                        }
                    ),
                    {},
                )
            if url.endswith("/api/orders"):
                return dojo.HttpResponse(503, json.dumps({"error": "database_unavailable"}), {})
            return dojo.HttpResponse(404, "{}", {})

        report_broken = dojo.verify_07(http_fn=broken_auth_http, sleep_fn=self._no_sleep, max_wait_s=5.0)
        self.assertFalse(report_broken.passed)
        # Non-transient auth error should not waste retries
        self.assertEqual(auth_calls["readyz"], 1)

        startup_calls = {"readyz": 0}

        def transient_then_fixed_http(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if url.endswith("/readyz"):
                startup_calls["readyz"] += 1
                if startup_calls["readyz"] == 1:
                    return dojo.HttpResponse(
                        503,
                        json.dumps({"status": "not_ready", "database": "error", "error": "the database system is starting up"}),
                        {},
                    )
                return dojo.HttpResponse(200, json.dumps({"status": "ready", "database": "ok"}), {})
            if url.endswith("/api/orders"):
                orders = [{"id": i, "order_code": f"ORD-700{i}"} for i in range(1, 6)]
                return dojo.HttpResponse(200, json.dumps({"status": "ok", "orders": orders}), {})
            return dojo.HttpResponse(404, "{}", {})

        report_fixed = dojo.verify_07(http_fn=transient_then_fixed_http, sleep_fn=self._no_sleep, max_wait_s=5.0)
        self.assertTrue(report_fixed.passed)
        self.assertEqual(startup_calls["readyz"], 2)

        def too_few_orders_http(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if url.endswith("/readyz"):
                return dojo.HttpResponse(200, json.dumps({"status": "ready", "database": "ok"}), {})
            if url.endswith("/api/orders"):
                return dojo.HttpResponse(200, json.dumps({"orders": [{"id": 1}]}), {})
            return dojo.HttpResponse(404, "{}", {})

        self.assertFalse(dojo.verify_07(http_fn=too_few_orders_http, sleep_fn=self._no_sleep, max_wait_s=2.0).passed)

    def test_verify_08_broken_seeding_and_fixed(self) -> None:
        def broken_seq_scan_http(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if url.endswith("/readyz"):
                return dojo.HttpResponse(200, json.dumps({"status": "ready", "database": "ok", "rows": 30000}), {})
            if "/api/orders/search" in url:
                return dojo.HttpResponse(
                    503,
                    json.dumps(
                        {
                            "error": "slow_query_guardrail",
                            "plan_node_type": "Seq Scan",
                            "has_seq_scan": True,
                            "plan_uses_index": False,
                            "execution_time_ms": 9.4,
                        }
                    ),
                    {},
                )
            return dojo.HttpResponse(404, "{}", {})

        self.assertFalse(dojo.verify_08(http_fn=broken_seq_scan_http, sleep_fn=self._no_sleep, max_wait_s=3.0).passed)

        calls = {"readyz": 0}

        def seeding_then_indexed_http(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if url.endswith("/readyz"):
                calls["readyz"] += 1
                if calls["readyz"] == 1:
                    return dojo.HttpResponse(503, json.dumps({"status": "seeding", "database": "initializing"}), {})
                return dojo.HttpResponse(200, json.dumps({"status": "ready", "database": "ok", "rows": 30000}), {})
            if "/api/orders/search?customer_code=CUST-0042" in url:
                return dojo.HttpResponse(
                    200,
                    json.dumps(
                        {
                            "customer_code": "CUST-0042",
                            "plan_uses_index": True,
                            "has_seq_scan": False,
                            "execution_time_ms": 0.14,
                            "orders": [{"id": 41, "customer_code": "CUST-0042"}],
                        }
                    ),
                    {},
                )
            return dojo.HttpResponse(404, "{}", {})

        report_fixed = dojo.verify_08(http_fn=seeding_then_indexed_http, sleep_fn=self._no_sleep, max_wait_s=5.0)
        self.assertTrue(report_fixed.passed)
        self.assertEqual(calls["readyz"], 2)

    def test_verify_09_broken_partial_and_fixed(self) -> None:
        def broken_http(method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if method == "GET" and url.endswith("/api/report"):
                return dojo.HttpResponse(504, "<html>504 Gateway Time-out</html>", {})
            if method == "POST" and url.endswith("/api/import"):
                return dojo.HttpResponse(413, "<html>413 Request Entity Too Large</html>", {})
            return dojo.HttpResponse(404, "{}", {})

        self.assertFalse(dojo.verify_09(http_fn=broken_http, sleep_fn=self._no_sleep).passed)

        def partial_timeout_only_fixed(method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if method == "GET" and url.endswith("/api/report"):
                return dojo.HttpResponse(200, json.dumps({"report": "ready", "duration_s": 1.4}), {})
            if method == "POST" and url.endswith("/api/import"):
                return dojo.HttpResponse(413, "<html>413 Request Entity Too Large</html>", {})
            return dojo.HttpResponse(404, "{}", {})

        self.assertFalse(dojo.verify_09(http_fn=partial_timeout_only_fixed, sleep_fn=self._no_sleep).passed)

        captured: dict[str, object] = {}

        def fixed_http(
            method: str,
            url: str,
            json_body: dict | None = None,
            insecure_tls: bool = False,
            **_kwargs: object,
        ) -> dojo.HttpResponse:
            self.assertTrue(url.startswith("https://127.0.0.1:18109"))
            self.assertTrue(insecure_tls)
            if method == "GET" and url.endswith("/api/report"):
                return dojo.HttpResponse(200, json.dumps({"report": "ready", "duration_s": 1.4}), {})
            if method == "POST" and url.endswith("/api/import"):
                encoded = json.dumps(json_body).encode("utf-8")
                captured["payload_bytes"] = len(encoded)
                return dojo.HttpResponse(201, json.dumps({"status": "imported", "imported_bytes": len(encoded)}), {})
            return dojo.HttpResponse(404, "{}", {})

        report_fixed = dojo.verify_09(http_fn=fixed_http, sleep_fn=self._no_sleep)
        self.assertTrue(report_fixed.passed)
        self.assertGreaterEqual(int(captured["payload_bytes"]), 4000)

    def test_verify_10_broken_partial_and_fixed(self) -> None:
        def broken_http(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if ":18110/api/v1/alerts" in url:
                return dojo.HttpResponse(200, json.dumps({"status": "success", "data": {"alerts": []}}), {})
            if ":18120/api/v2/alerts" in url:
                return dojo.HttpResponse(200, json.dumps([]), {})
            return dojo.HttpResponse(404, "{}", {})

        self.assertFalse(dojo.verify_10(http_fn=broken_http, sleep_fn=self._no_sleep, max_wait_s=2.0).passed)

        # Partial fix: alert fires in Prometheus, but Alertmanager port is still wrong (9099) -> empty AM list
        def partial_http(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if ":18110/api/v1/alerts" in url:
                return dojo.HttpResponse(
                    200,
                    json.dumps(
                        {
                            "status": "success",
                            "data": {
                                "alerts": [
                                    {"labels": {"alertname": "OrdersApiDegraded", "severity": "critical"}, "state": "firing"}
                                ]
                            },
                        }
                    ),
                    {},
                )
            if ":18120/api/v2/alerts" in url:
                return dojo.HttpResponse(200, json.dumps([]), {})
            return dojo.HttpResponse(404, "{}", {})

        self.assertFalse(dojo.verify_10(http_fn=partial_http, sleep_fn=self._no_sleep, max_wait_s=2.0).passed)

        # Fixed after 1 poll retry
        polls = {"n": 0}

        def fixed_after_poll(_method: str, url: str, **_kwargs: object) -> dojo.HttpResponse:
            if ":18110/api/v1/alerts" in url:
                polls["n"] += 1
                alerts = (
                    []
                    if polls["n"] == 1
                    else [{"labels": {"alertname": "OrdersApiDegraded", "severity": "critical"}, "state": "firing"}]
                )
                return dojo.HttpResponse(200, json.dumps({"status": "success", "data": {"alerts": alerts}}), {})
            if ":18120/api/v2/alerts" in url:
                am_alerts = (
                    []
                    if polls["n"] == 1
                    else [
                        {
                            "labels": {"alertname": "OrdersApiDegraded", "job": "orders-api"},
                            "status": {"state": "active", "silencedBy": [], "inhibitedBy": []},
                        }
                    ]
                )
                return dojo.HttpResponse(200, json.dumps(am_alerts), {})
            return dojo.HttpResponse(404, "{}", {})

        report_ok = dojo.verify_10(http_fn=fixed_after_poll, sleep_fn=self._no_sleep, max_wait_s=4.0)
        self.assertTrue(report_ok.passed)
        self.assertEqual(polls["n"], 2)


class TestCLISmokeAndConfidentiality(unittest.TestCase):
    def test_cli_list_hint_solution_and_apply_fix_guard(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = dojo.main(["list"])
        self.assertEqual(rc, 0)
        output = buf.getvalue()
        for idx in ("01", "02", "03", "04", "05", "06", "07", "08", "09", "10"):
            self.assertIn(idx, output)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = dojo.main(["hint", "08", "--level", "2"])
        self.assertEqual(rc, 0)
        self.assertIn("Nivel 2", buf.getvalue())

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = dojo.main(["solution", "10"])
        self.assertEqual(rc, 0)
        self.assertIn("OrdersApiDegraded", buf.getvalue())

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = dojo.main(["apply-fix", "01"])
        self.assertEqual(rc, 2)

    def test_apply_fix_runs_down_v_before_up(self) -> None:
        recorded_cmds: list[list[str]] = []
        orig_run = dojo.run_docker_command
        orig_apply = dojo.apply_fixed_overlay

        def fake_run(cmd: list[str]) -> int:
            recorded_cmds.append(list(cmd))
            return 0

        with tempfile.TemporaryDirectory() as tmp:
            fake_ws = Path(tmp) / "workspace"
            fake_ws.mkdir()
            (fake_ws / "compose.yaml").write_text("name: sre-dojo-08\n", encoding="utf-8")

            def fake_apply(_spec: dojo.IncidentSpec) -> tuple[Path, list[str]]:
                return fake_ws, ["init.sql"]

            try:
                dojo.run_docker_command = fake_run  # type: ignore[assignment]
                dojo.apply_fixed_overlay = fake_apply  # type: ignore[assignment]
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = dojo.main(["apply-fix", "08", "--confirm"])
                self.assertEqual(rc, 0)
                self.assertEqual(len(recorded_cmds), 2)
                self.assertIn("down", recorded_cmds[0])
                self.assertIn("-v", recorded_cmds[0])
                self.assertIn("--remove-orphans", recorded_cmds[0])
                self.assertIn("up", recorded_cmds[1])
                self.assertIn("--force-recreate", recorded_cmds[1])
            finally:
                dojo.run_docker_command = orig_run  # type: ignore[assignment]
                dojo.apply_fixed_overlay = orig_apply  # type: ignore[assignment]

    def test_zero_confidential_strings(self) -> None:
        forbidden_org = "ser" + "in"
        email_re = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
        phone_re = re.compile(r"(?:\+55\s*\d{2}\s*|\(\d{2}\)\s*)9?\d{4}-?\d{4}")

        for path in DOJO_ROOT.rglob("*"):
            if not path.is_file():
                continue
            if {".git", "__pycache__", ".state", "workspace"}.intersection(path.parts):
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            self.assertNotIn(
                forbidden_org,
                text.lower(),
                f"Confidential institutional string found in {path}",
            )
            self.assertIsNone(email_re.search(text), f"Email address found in {path}")
            self.assertIsNone(phone_re.search(text), f"Phone number found in {path}")


class TestLiveIncidentAppLogic(unittest.TestCase):
    """In-process HTTP + SQLite verification of incident server logic (no Docker)."""

    @staticmethod
    def _load_server_module(incident_slug: str, env_overrides: dict[str, str]):
        server_path = dojo.INCIDENTS_DIR / incident_slug / "broken" / "app" / "server.py"
        saved = {k: os.environ.get(k) for k in env_overrides}
        prev_no_bytecode = sys.dont_write_bytecode
        try:
            sys.dont_write_bytecode = True
            os.environ.update(env_overrides)
            spec = importlib.util.spec_from_file_location(f"test_mod_{incident_slug.replace('-', '_')}", server_path)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
        finally:
            sys.dont_write_bytecode = prev_no_bytecode
            for k, old in saved.items():
                if old is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = old

    def test_incident_05_real_sqlite_contention_broken_vs_fixed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Broken config: DELETE + 1ms busy_timeout -> must produce HTTP 500 lock errors
            db_broken = str(Path(tmp) / "broken.db")
            mod_broken = self._load_server_module(
                "05-sqlite-lock-contention",
                {
                    "DB_PATH": db_broken,
                    "SQLITE_JOURNAL_MODE": "DELETE",
                    "SQLITE_BUSY_TIMEOUT_MS": "1",
                    "WRITE_HOLD_MS": "40",
                },
            )
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                mod_broken.init_db()
                srv = ThreadingHTTPServer(("127.0.0.1", 0), mod_broken.EventsHandler)
                port = srv.server_address[1]
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    def post_broken(i: int) -> dojo.HttpResponse:
                        return dojo.http_request("POST", f"http://127.0.0.1:{port}/events", json_body={"seq": i})

                    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                        res_broken = list(pool.map(post_broken, range(12)))
                    self.assertTrue(
                        any(r.status == 500 for r in res_broken),
                        f"Expected lock failure (HTTP 500) in broken mode, got {[r.status for r in res_broken]}",
                    )
                finally:
                    srv.shutdown()
                    srv.server_close()

            # Fixed config: WAL + 5000ms busy_timeout -> 12/12 HTTP 201 and journal_mode == wal
            db_fixed = str(Path(tmp) / "fixed.db")
            mod_fixed = self._load_server_module(
                "05-sqlite-lock-contention",
                {
                    "DB_PATH": db_fixed,
                    "SQLITE_JOURNAL_MODE": "WAL",
                    "SQLITE_BUSY_TIMEOUT_MS": "5000",
                    "WRITE_HOLD_MS": "40",
                },
            )
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                mod_fixed.init_db()
                srv2 = ThreadingHTTPServer(("127.0.0.1", 0), mod_fixed.EventsHandler)
                port2 = srv2.server_address[1]
                t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
                t2.start()
                try:
                    def post_fixed(i: int) -> dojo.HttpResponse:
                        return dojo.http_request("POST", f"http://127.0.0.1:{port2}/events", json_body={"seq": i})

                    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                        res_fixed = list(pool.map(post_fixed, range(12)))
                    self.assertEqual([r.status for r in res_fixed], [201] * 12)
                    stats = dojo.http_request("GET", f"http://127.0.0.1:{port2}/stats").json()
                    self.assertEqual(stats["journal_mode"], "wal")
                    self.assertEqual(stats["events_count"], 12)
                finally:
                    srv2.shutdown()
                    srv2.server_close()

    def test_incident_08_explain_plan_inspector(self) -> None:
        mod = self._load_server_module("08-postgres-slow-query-index", {})
        seq_plan = [
            {
                "Plan": {
                    "Node Type": "Limit",
                    "Plans": [
                        {
                            "Node Type": "Sort",
                            "Plans": [
                                {
                                    "Node Type": "Seq Scan",
                                    "Relation Name": "orders_audit",
                                }
                            ],
                        }
                    ],
                },
                "Execution Time": 11.42,
            }
        ]
        seq_info = mod.inspect_explain_plan(seq_plan)
        self.assertTrue(seq_info["has_seq_scan"])
        self.assertFalse(seq_info["plan_uses_index"])
        self.assertEqual(seq_info["plan_node_type"], "Seq Scan")

        idx_plan = [
            {
                "Plan": {
                    "Node Type": "Limit",
                    "Plans": [
                        {
                            "Node Type": "Index Scan",
                            "Index Name": "idx_orders_audit_customer_created",
                            "Relation Name": "orders_audit",
                        }
                    ],
                },
                "Execution Time": 0.17,
            }
        ]
        idx_info = mod.inspect_explain_plan(idx_plan)
        self.assertFalse(idx_info["has_seq_scan"])
        self.assertTrue(idx_info["plan_uses_index"])
        self.assertEqual(idx_info["indexes_used"], ["idx_orders_audit_customer_created"])

    def test_incident_09_reports_api_in_process(self) -> None:
        mod = self._load_server_module("09-nginx-tls-timeout-413", {"REPORT_SLEEP_S": "0.02"})
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.ReportsHandler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                rep = dojo.http_request("GET", f"http://127.0.0.1:{port}/api/report")
                self.assertEqual(rep.status, 200)
                self.assertEqual(rep.json()["report"], "ready")

                small = dojo.http_request("POST", f"http://127.0.0.1:{port}/api/import", json_body={"tiny": True})
                self.assertEqual(small.status, 400)

                big = dojo.http_request(
                    "POST",
                    f"http://127.0.0.1:{port}/api/import",
                    json_body={"batch": "dojo-09", "data": "x" * 4064},
                )
                self.assertEqual(big.status, 201)
                self.assertEqual(big.json()["imported_bytes"], 4096)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_incident_10_metrics_exporter_in_process(self) -> None:
        mod = self._load_server_module("10-prometheus-alertmanager-routing", {})
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.DegradedMetricsHandler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                metrics = dojo.http_request("GET", f"http://127.0.0.1:{port}/metrics")
                self.assertEqual(metrics.status, 200)
                self.assertIn('dojo_service_up{job="orders-api",env="lab"} 0', metrics.body)
                self.assertIn('dojo_http_errors_total{job="orders-api"} 42', metrics.body)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_incident_06_real_rollback_contract_broken_vs_fixed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Broken: v1 + ALLOW_EM_SEPARACAO_WRITE=true
            mod_broken = self._load_server_module(
                "06-rollback-contract-500",
                {
                    "DB_PATH": str(Path(tmp) / "r_broken.db"),
                    "APP_VERSION": "v1",
                    "ALLOW_EM_SEPARACAO_WRITE": "true",
                },
            )
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                mod_broken.init_db()
                srv = ThreadingHTTPServer(("127.0.0.1", 0), mod_broken.RollbackOrdersHandler)
                port = srv.server_address[1]
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    r1 = dojo.http_request("GET", f"http://127.0.0.1:{port}/pedidos/1001")
                    self.assertEqual(r1.status, 500)
                    r2 = dojo.http_request(
                        "POST",
                        f"http://127.0.0.1:{port}/pedidos/1002/status",
                        json_body={"status": "EM_SEPARACAO"},
                    )
                    self.assertEqual(r2.status, 200)
                finally:
                    srv.shutdown()
                    srv.server_close()

            # Fixed: v1.1 + ALLOW_EM_SEPARACAO_WRITE=false
            mod_fixed = self._load_server_module(
                "06-rollback-contract-500",
                {
                    "DB_PATH": str(Path(tmp) / "r_fixed.db"),
                    "APP_VERSION": "v1.1",
                    "ALLOW_EM_SEPARACAO_WRITE": "false",
                },
            )
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                mod_fixed.init_db()
                srv2 = ThreadingHTTPServer(("127.0.0.1", 0), mod_fixed.RollbackOrdersHandler)
                port2 = srv2.server_address[1]
                t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
                t2.start()
                try:
                    r1 = dojo.http_request("GET", f"http://127.0.0.1:{port2}/pedidos/1001")
                    self.assertEqual(r1.status, 200)
                    self.assertEqual(r1.json()["status"], "EM_SEPARACAO")
                    r2 = dojo.http_request(
                        "POST",
                        f"http://127.0.0.1:{port2}/pedidos/1002/status",
                        json_body={"status": "EM_SEPARACAO"},
                    )
                    self.assertEqual(r2.status, 400)
                    r3 = dojo.http_request("GET", f"http://127.0.0.1:{port2}/pedidos/1002")
                    self.assertEqual(r3.status, 200)
                    self.assertEqual(r3.json()["status"], "PAGO")
                finally:
                    srv2.shutdown()
                    srv2.server_close()


if __name__ == "__main__":
    unittest.main()
