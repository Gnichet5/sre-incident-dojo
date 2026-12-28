#!/usr/bin/env python3
"""SRE Incident Dojo — Offline Docker Break-Fix CLI (Python 3.12+ stdlib only)."""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import datetime
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

DOJO_ROOT = Path(__file__).resolve().parent
INCIDENTS_DIR = DOJO_ROOT / "incidents"
STATE_DIR = DOJO_ROOT / ".state"
STATE_FILE = STATE_DIR / "progress.json"


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


@dataclasses.dataclass(frozen=True)
class HttpResponse:
    status: int
    body: str
    headers: dict[str, str]
    error: str | None = None

    def json(self) -> Any:
        return json.loads(self.body)


@dataclasses.dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    detail: str


@dataclasses.dataclass(frozen=True)
class VerificationReport:
    incident_id: str
    passed: bool
    checks: list[CheckResult]


@dataclasses.dataclass(frozen=True)
class IncidentSpec:
    id: str
    slug: str
    project_name: str
    title: str
    difficulty: str
    stack: str
    ports: tuple[str, ...]
    target_url: str
    alert_ticket: str
    starter_commands: tuple[str, ...]
    hints: dict[int, str]
    solution: dict[str, str]


INCIDENTS: tuple[IncidentSpec, ...] = (
    IncidentSpec(
        id="01",
        slug="01-nginx-502",
        project_name="sre-dojo-01",
        title="Nginx 502 Bad Gateway (Upstream Port Mismatch)",
        difficulty="Junior",
        stack="Nginx + Python API",
        ports=("127.0.0.1:18101",),
        target_url="http://127.0.0.1:18101/api/orders",
        alert_ticket=(
            "[P1 | PagerDuty #INC-101] Edge Proxy 5xx Spike — orders-edge\n"
            "Servico: orders-gateway (Nginx)\n"
            "Sintoma: Clientes recebendo HTTP 502 Bad Gateway em /api/orders e /healthz.\n"
            "Impacto: 100% das consultas de pedidos falhando apos ajuste recente no reverse proxy."
        ),
        starter_commands=(
            "curl -i http://127.0.0.1:18101/api/orders",
            "docker ps --filter \"name=sre-dojo-01\"",
            "docker logs --tail 30 sre-dojo-01-nginx",
            "docker logs --tail 30 sre-dojo-01-backend",
        ),
        hints={
            1: (
                "Nivel 1 (Onde olhar): Inspecione os logs do container Nginx (`docker logs sre-dojo-01-nginx`) "
                "e compare com a porta anunciada nos logs do backend (`docker logs sre-dojo-01-backend`)."
            ),
            2: (
                "Nivel 2 (Mecanismo falhando): O Nginx retorna 502 com `111: Connection refused` ao tentar "
                "conectar no upstream `backend`. O servico backend esta ouvindo em outra porta interna."
            ),
            3: (
                "Nivel 3 (Correcao exata): Em `workspace/nginx.conf`, altere `proxy_pass http://backend:8000;` "
                "para `proxy_pass http://backend:8080;` e recrie o stack com "
                "`docker compose -f <workspace>/compose.yaml up -d --force-recreate`."
            ),
        },
        solution={
            "root_cause": (
                "O arquivo `nginx.conf` encaminhava o trafego para `http://backend:8000`, mas o container "
                "`sre-dojo-01-backend` escuta na porta `8080`. O TCP handshake era recusado (RST / Connection refused), "
                "fazendo o Nginx devolver HTTP 502 Bad Gateway."
            ),
            "exact_fix": (
                "Em `incidents/01-nginx-502/workspace/nginx.conf`, corrigir `proxy_pass http://backend:8000;` "
                "para `proxy_pass http://backend:8080;` e recriar o container Nginx."
            ),
            "verification_commands": (
                "curl -i http://127.0.0.1:18101/healthz\n"
                "curl -i http://127.0.0.1:18101/api/orders\n"
                "python dojo.py verify 01"
            ),
            "prevention_lesson": (
                "Padronizar portas via variaveis de ambiente/templates compartilhados entre servico e ingress, "
                "executar `nginx -t` + teste de contrato HTTP no CI e configurar readiness probes no upstream."
            ),
        },
    ),
    IncidentSpec(
        id="02",
        slug="02-readonly-crash",
        project_name="sre-dojo-02",
        title="Container CrashLoop (Read-Only RootFS & Non-Root UID 10001)",
        difficulty="Pleno",
        stack="Docker Hardening + SQLite",
        ports=("127.0.0.1:18102",),
        target_url="http://127.0.0.1:18102/healthz",
        alert_ticket=(
            "[P1 | PagerDuty #INC-102] CrashLoopBackOff — inventory-api\n"
            "Servico: inventory-api (hardened container)\n"
            "Sintoma: Container reiniciando continuamente apos habilitar hardening de seguranca.\n"
            "Restricao de Seguranca: Nao e permitido desabilitar `read_only`, `cap_drop: [ALL]` ou rodar como root."
        ),
        starter_commands=(
            "docker ps -a --filter \"name=sre-dojo-02\"",
            "docker logs --tail 30 sre-dojo-02-app",
            "docker inspect sre-dojo-02-app --format \"Readonly={{.HostConfig.ReadonlyRootfs}} User={{.Config.User}}\"",
        ),
        hints={
            1: (
                "Nivel 1 (Onde olhar): Veja os logs de erro fatal em `docker logs sre-dojo-02-app` "
                "e confira os mounts `tmpfs` e variaveis de ambiente em `workspace/compose.yaml`."
            ),
            2: (
                "Nivel 2 (Mecanismo falhando): O container roda com `read_only: true` e `user: 10001:10001`, "
                "impedindo escrita no diretorio `/app/data`. Existe um volume `tmpfs` gravavel montado em `/tmp`."
            ),
            3: (
                "Nivel 3 (Correcao exata): Em `workspace/compose.yaml`, mantenha todas as flags de hardening "
                "e altere `DB_PATH=/app/data/orders.db` para `DB_PATH=/tmp/orders.db`. Depois execute "
                "`docker compose -f <workspace>/compose.yaml up -d --force-recreate`."
            ),
        },
        solution={
            "root_cause": (
                "Apos o hardening (`read_only: true`, `user: 10001:10001`, `cap_drop: [ALL]`), o servico "
                "continuou tentando criar `/app/data/orders.db` no sistema de arquivos raiz somente leitura, "
                "falhando com `Errno 30: Read-only file system` em loop."
            ),
            "exact_fix": (
                "Em `incidents/02-readonly-crash/workspace/compose.yaml`, alterar `DB_PATH=/app/data/orders.db` "
                "para `DB_PATH=/tmp/orders.db`, utilizando o `tmpfs` ja montado em `/tmp` sem relaxar o hardening."
            ),
            "verification_commands": (
                "curl -i http://127.0.0.1:18102/healthz\n"
                "curl -i -X POST http://127.0.0.1:18102/items -H \"Content-Type: application/json\" -d \"{\\\"name\\\":\\\"item-1\\\"}\"\n"
                "python dojo.py verify 02"
            ),
            "prevention_lesson": (
                "Separar estado mutavel de codigo imutavel (12-Factor): rodar testes de smoke no CI com "
                "`--read-only --user 10001:10001 --cap-drop ALL` antes de promover imagens para producao."
            ),
        },
    ),
    IncidentSpec(
        id="03",
        slug="03-prometheus-target-down",
        project_name="sre-dojo-03",
        title="Prometheus Scrape Target DOWN + Wrong Metrics Path",
        difficulty="Pleno",
        stack="Prometheus + Python App",
        ports=("127.0.0.1:18103", "127.0.0.1:18113"),
        target_url="http://127.0.0.1:18103/targets",
        alert_ticket=(
            "[P2 | Slack #sre-alerts] PrometheusTargetDown — job=orders-app\n"
            "Servico: observability / prometheus\n"
            "Sintoma: Dashboards de pedidos sem dados e metrica `dojo_orders_requests_total` ausente no Prometheus.\n"
            "Aplicacao: `orders-app` responde localmente em http://127.0.0.1:18113, mas target esta DOWN."
        ),
        starter_commands=(
            "curl -s http://127.0.0.1:18103/api/v1/targets",
            "curl -i http://127.0.0.1:18113/metrics",
            "docker logs --tail 30 sre-dojo-03-orders-app",
        ),
        hints={
            1: (
                "Nivel 1 (Onde olhar): Consulte `http://127.0.0.1:18103/api/v1/targets` (ou a UI em /targets) "
                "para ver `scrapeUrl` e `lastError`, e confira qual porta/rota `orders-app` realmente expoe."
            ),
            2: (
                "Nivel 2 (Mecanismo falhando): O job `orders-app` no Prometheus esta configurado com porta e "
                "`metrics_path` incorretos (dupla divergencia de configuracao de scrape)."
            ),
            3: (
                "Nivel 3 (Correcao exata): Em `workspace/prometheus.yml`, altere `metrics_path: /metricz` para "
                "`metrics_path: /metrics` e `targets: [\"orders-app:9090\"]` para `targets: [\"orders-app:8080\"]`, "
                "depois recrie/reinicie o Prometheus."
            ),
        },
        solution={
            "root_cause": (
                "O arquivo `prometheus.yml` apontava o job `orders-app` para `orders-app:9090` com `metrics_path: /metricz`, "
                "enquanto a aplicacao expoe metricas Prometheus na porta `8080` e caminho `/metrics`."
            ),
            "exact_fix": (
                "Em `incidents/03-prometheus-target-down/workspace/prometheus.yml`, corrigir `metrics_path: /metrics` "
                "e `targets: [\"orders-app:8080\"]`, e recarregar/recriar o container Prometheus."
            ),
            "verification_commands": (
                "curl -s http://127.0.0.1:18103/api/v1/targets\n"
                "curl -s \"http://127.0.0.1:18103/api/v1/query?query=dojo_orders_requests_total\"\n"
                "python dojo.py verify 03"
            ),
            "prevention_lesson": (
                "Validar `prometheus.yml` com `promtool check config` no CI, padronizar `/metrics` via service discovery "
                "(anotacoes Kubernetes/ECS) e manter alerta `up == 0` para detectar regressao de scrape imediatamente."
            ),
        },
    ),
    IncidentSpec(
        id="04",
        slug="04-proxy-headers-health",
        project_name="sre-dojo-04",
        title="Reverse Proxy Missing X-Forwarded-Proto + Broken Healthcheck",
        difficulty="Pleno",
        stack="Nginx + Python API",
        ports=("127.0.0.1:18104",),
        target_url="http://127.0.0.1:18104/api/secure",
        alert_ticket=(
            "[P1 | PagerDuty #INC-104] Payments API 403 + Container Unhealthy\n"
            "Servico: payments-gateway atras do Nginx TLS-terminating proxy\n"
            "Sintoma 1: Requisicoes em /api/secure retornando HTTP 403 (insecure_transport).\n"
            "Sintoma 2: Orquestrador marcando container `sre-dojo-04-api` como `(unhealthy)`."
        ),
        starter_commands=(
            "curl -i http://127.0.0.1:18104/api/secure",
            "docker ps --filter \"name=sre-dojo-04\"",
            "docker inspect sre-dojo-04-api --format \"{{json .State.Health}}\"",
            "curl -i http://127.0.0.1:18104/healthz",
        ),
        hints={
            1: (
                "Nivel 1 (Onde olhar): Leia o corpo JSON do HTTP 403 em `/api/secure` e inspecione "
                "`State.Health` de `sre-dojo-04-api` para ver qual URL o healthcheck esta chamando."
            ),
            2: (
                "Nivel 2 (Mecanismo falhando): Ha dois defeitos simultaneos: (1) o Nginx nao envia o cabecalho "
                "`X-Forwarded-Proto: https`; (2) o healthcheck do `compose.yaml` consulta `/health` (404) em vez de `/healthz`."
            ),
            3: (
                "Nivel 3 (Correcao exata): (1) Em `workspace/nginx.conf`, adicione "
                "`proxy_set_header X-Forwarded-Proto https;` dentro de `location /`; "
                "(2) em `workspace/compose.yaml`, altere `/health` para `/healthz` no healthcheck do servico `api` "
                "e recrie o stack com `up -d --force-recreate`."
            ),
        },
        solution={
            "root_cause": (
                "Dois erros de integracao entre proxy/orquestrador e API: o Nginx omitia `X-Forwarded-Proto: https`, "
                "levando a API a rejeitar `/api/secure` com 403; e o `healthcheck` no `compose.yaml` consultava `/health` "
                "(HTTP 404) enquanto a API expoe `/healthz`, deixando o container permanentemente `unhealthy`."
            ),
            "exact_fix": (
                "Adicionar `proxy_set_header X-Forwarded-Proto https;` em `workspace/nginx.conf` e trocar `/health` "
                "por `/healthz` no healthcheck de `workspace/compose.yaml`, recriando os containers."
            ),
            "verification_commands": (
                "curl -i http://127.0.0.1:18104/api/secure\n"
                "docker inspect sre-dojo-04-api --format \"{{.State.Health.Status}}\"\n"
                "python dojo.py verify 04"
            ),
            "prevention_lesson": (
                "Documentar contrato de headers de proxy reverso (`X-Forwarded-Proto`, `X-Forwarded-For`, `Host`) e "
                "padronizar endpoints de health (`/healthz`, `/readyz`) validados por testes de integracao automatizados."
            ),
        },
    ),
    IncidentSpec(
        id="05",
        slug="05-sqlite-lock-contention",
        project_name="sre-dojo-05",
        title="SQLite 'database is locked' Under Concurrent Load",
        difficulty="Pleno/Senior",
        stack="Python Threaded API + SQLite",
        ports=("127.0.0.1:18105",),
        target_url="http://127.0.0.1:18105/stats",
        alert_ticket=(
            "[P1 | PagerDuty #INC-105] High Error Rate on Burst Writes — events-api\n"
            "Servico: events-api (ingestao concorrente em SQLite)\n"
            "Sintoma: Requisicoes isoladas funcionam, mas rajadas concorrentes de POST /events geram HTTP 500 "
            "com erro `database is locked`."
        ),
        starter_commands=(
            "curl -i http://127.0.0.1:18105/stats",
            "docker logs --tail 30 sre-dojo-05-events-api",
            "python dojo.py verify 05",
        ),
        hints={
            1: (
                "Nivel 1 (Onde olhar): Consulte `GET http://127.0.0.1:18105/stats` e as variaveis de ambiente "
                "de SQLite em `workspace/compose.yaml`."
            ),
            2: (
                "Nivel 2 (Mecanismo falhando): O banco esta em `journal_mode=DELETE` com `busy_timeout=1ms`. "
                "Como cada transacao de escrita segura o lock por ~40ms, qualquer escrita concorrente estoura o timeout "
                "de 1ms imediatamente."
            ),
            3: (
                "Nivel 3 (Correcao exata): Em `workspace/compose.yaml`, ajuste `SQLITE_JOURNAL_MODE=WAL` e "
                "`SQLITE_BUSY_TIMEOUT_MS=5000`, e recrie o container com `up -d --force-recreate`."
            ),
        },
        solution={
            "root_cause": (
                "O SQLite foi inicializado com `journal_mode=DELETE` e `busy_timeout=1ms`. Sob 12 requisicoes "
                "concorrentes de escrita (40ms cada), as threads aguardam apenas 1ms pelo lock de escrita e "
                "falham com `sqlite3.OperationalError: database is locked` (HTTP 500)."
            ),
            "exact_fix": (
                "Em `incidents/05-sqlite-lock-contention/workspace/compose.yaml`, configurar "
                "`SQLITE_JOURNAL_MODE=WAL` e `SQLITE_BUSY_TIMEOUT_MS=5000` e recriar o container."
            ),
            "verification_commands": (
                "curl -s http://127.0.0.1:18105/stats\n"
                "python dojo.py verify 05"
            ),
            "prevention_lesson": (
                "Para SQLite em servicos concorrentes, habilitar sempre `PRAGMA journal_mode=WAL`, definir "
                "`PRAGMA busy_timeout` adequado ao p99 de escrita, manter transacoes curtas e executar testes de "
                "carga concorrente no pipeline antes de liberar em producao."
            ),
        },
    ),
    IncidentSpec(
        id="06",
        slug="06-rollback-contract-500",
        project_name="sre-dojo-06",
        title="Broken Rollback v2 -> v1 Causing HTTP 500 on New Enum State",
        difficulty="Senior",
        stack="Python API + SQLite",
        ports=("127.0.0.1:18106",),
        target_url="http://127.0.0.1:18106/pedidos/1001",
        alert_ticket=(
            "[P1 | PagerDuty #INC-106] Post-Rollback HTTP 500 — orders-api\n"
            "Contexto: Deploy da `v2` gravou pedidos no novo status `EM_SEPARACAO`. Apos rollback emergencial "
            "para `v1`, consultas a pedidos existentes retornam HTTP 500 e clientes ainda conseguem gravar `EM_SEPARACAO`.\n"
            "Objetivo: Restaurar leitura sem 500 para o pedido #1001 E bloquear novas escritas de `EM_SEPARACAO` (HTTP 400)."
        ),
        starter_commands=(
            "curl -i http://127.0.0.1:18106/pedidos/1001",
            "curl -i http://127.0.0.1:18106/healthz",
            "docker logs --tail 30 sre-dojo-06-orders-api",
        ),
        hints={
            1: (
                "Nivel 1 (Onde olhar): Inspecione `GET /pedidos/1001`, `GET /healthz`, os logs do container "
                "e as variaveis `APP_VERSION` e `ALLOW_EM_SEPARACAO_WRITE` em `workspace/compose.yaml`."
            ),
            2: (
                "Nivel 2 (Mecanismo falhando): A versao `v1` nao reconhece o enum `EM_SEPARACAO` ja gravado "
                "no banco (crashando com `ValueError`), enquanto `ALLOW_EM_SEPARACAO_WRITE=true` continua "
                "permitindo que novos registros entrem nesse estado."
            ),
            3: (
                "Nivel 3 (Correcao exata): Em `workspace/compose.yaml`, promova para o leitor retrocompativel "
                "`APP_VERSION=v1.1` e desative novas escritas com `ALLOW_EM_SEPARACAO_WRITE=false`, "
                "recriando o container com `up -d --force-recreate`."
            ),
        },
        solution={
            "root_cause": (
                "O rollback direto de `v2` para `v1` quebrou o contrato de dados (forward/backward compatibility): "
                "a `v2` ja havia persistido `EM_SEPARACAO` no pedido `#1001`, fazendo a `v1` estrita falhar com "
                "`ValueError: Unknown status EM_SEPARACAO` (HTTP 500). Alem disso, a feature flag de escrita "
                "permanecia ligada (`ALLOW_EM_SEPARACAO_WRITE=true`)."
            ),
            "exact_fix": (
                "Em `incidents/06-rollback-contract-500/workspace/compose.yaml`, configurar `APP_VERSION=v1.1` "
                "(leitor retrocompativel) e `ALLOW_EM_SEPARACAO_WRITE=false` (bloqueia novas escritas com HTTP 400), "
                "e recriar o container."
            ),
            "verification_commands": (
                "curl -i http://127.0.0.1:18106/pedidos/1001\n"
                "curl -i -X POST http://127.0.0.1:18106/pedidos/1002/status -H \"Content-Type: application/json\" -d \"{\\\"status\\\":\\\"EM_SEPARACAO\\\"}\"\n"
                "python dojo.py verify 06"
            ),
            "prevention_lesson": (
                "Aplicar padrao Expand & Contract em mudancas de schema/enum: primeiro publicar leitores tolerantes "
                "(roll-forward compat), so depois habilitar a escrita via feature flag desacoplada do deploy. "
                "Em incidentes de contrato de dados, preferir roll-forward + kill switch a rollback cego."
            ),
        },
    ),
    IncidentSpec(
        id="07",
        slug="07-postgres-auth-conn",
        project_name="sre-dojo-07",
        title="PostgreSQL Auth & Database Mismatch (503 Service Unavailable)",
        difficulty="Junior/Pleno",
        stack="PostgreSQL 16 + Python API",
        ports=("127.0.0.1:18107",),
        target_url="http://127.0.0.1:18107/api/orders",
        alert_ticket=(
            "[P1 | PagerDuty #INC-107] Orders API Readiness Failing — 503 Service Unavailable\n"
            "Servico: orders-api + PostgreSQL 16 (db:5432)\n"
            "Sintoma: GET /healthz responde 200 (processo vivo), mas GET /readyz e GET /api/orders falham com HTTP 503.\n"
            "Impacto: 100% das consultas ao banco de pedidos rejeitadas apos rotacao de configuracao de ambiente."
        ),
        starter_commands=(
            "curl -i http://127.0.0.1:18107/healthz",
            "curl -i http://127.0.0.1:18107/readyz",
            "curl -i http://127.0.0.1:18107/api/orders",
            "docker logs --tail 30 sre-dojo-07-api",
            "docker logs --tail 30 sre-dojo-07-db",
        ),
        hints={
            1: (
                "Nivel 1 (Onde olhar): Compare o erro retornado em `GET /readyz` e `docker logs sre-dojo-07-api` "
                "com as variaveis `POSTGRES_*` do servico `db` e `PG*` do servico `api` em `workspace/compose.yaml`."
            ),
            2: (
                "Nivel 2 (Mecanismo falhando): O PostgreSQL inicializou usuario `orders_app` e banco `orders_prod`, "
                "mas a API tenta autenticar com usuario (`PGUSER`), senha (`PGPASSWORD`) e banco (`PGDATABASE`) divergentes."
            ),
            3: (
                "Nivel 3 (Correcao exata): Em `workspace/compose.yaml`, ajuste o bloco `environment` de `api` para "
                "`PGUSER=orders_app`, `PGPASSWORD=dojo_pg_secret_07` e `PGDATABASE=orders_prod`, depois recrie o stack "
                "com `docker compose -p sre-dojo-07 -f <workspace>/compose.yaml up -d --force-recreate`."
            ),
        },
        solution={
            "root_cause": (
                "O container `sre-dojo-07-db` foi provisionado com `POSTGRES_USER=orders_app`, "
                "`POSTGRES_PASSWORD=dojo_pg_secret_07` e `POSTGRES_DB=orders_prod`, mas o servico `api` "
                "estava configurado com `PGUSER=orders_admin`, `PGPASSWORD=wrong_password_123` e "
                "`PGDATABASE=orders_staging`. Como `/healthz` valida apenas liveness do processo, o container "
                "permanecia vivo enquanto `/readyz` e `/api/orders` falhavam com HTTP 503."
            ),
            "exact_fix": (
                "Em `incidents/07-postgres-auth-conn/workspace/compose.yaml`, alinhar `PGUSER=orders_app`, "
                "`PGPASSWORD=dojo_pg_secret_07` e `PGDATABASE=orders_prod` no servico `api` e recriar o container."
            ),
            "verification_commands": (
                "curl -i http://127.0.0.1:18107/readyz\n"
                "curl -i http://127.0.0.1:18107/api/orders\n"
                "docker exec sre-dojo-07-api pg_isready -h db -p 5432 -U orders_app -d orders_prod\n"
                "python dojo.py verify 07"
            ),
            "prevention_lesson": (
                "Separar liveness (`/healthz`) de readiness (`/readyz`) no orquestrador, injetar credenciais "
                "a partir de uma fonte unica (Secrets Manager / External Secrets) e executar smoke test de "
                "conexao SQL no deploy antes de promover trafego."
            ),
        },
    ),
    IncidentSpec(
        id="08",
        slug="08-postgres-slow-query-index",
        project_name="sre-dojo-08",
        title="PostgreSQL Full Table Seq Scan Guardrail (EXPLAIN ANALYZE Tuning)",
        difficulty="Pleno/Senior",
        stack="PostgreSQL 16 + Python API",
        ports=("127.0.0.1:18108",),
        target_url="http://127.0.0.1:18108/api/orders/search?customer_code=CUST-0042",
        alert_ticket=(
            "[P1 | PagerDuty #INC-108] Slow Query Guardrail Tripped — orders-audit-api\n"
            "Servico: orders-audit-api + PostgreSQL 16 (30.000 linhas em orders_audit)\n"
            "Sintoma: GET /api/orders/search?customer_code=CUST-0042 retorna HTTP 503 (`slow_query_guardrail`).\n"
            "Impacto: Busca de auditoria por cliente bloqueada porque o plano de execucao faz Seq Scan completo."
        ),
        starter_commands=(
            "curl -i http://127.0.0.1:18108/readyz",
            "curl -i \"http://127.0.0.1:18108/api/orders/search?customer_code=CUST-0042\"",
            "docker exec sre-dojo-08-db psql -U audit_app -d orders_audit_db -c \"\\d orders_audit\"",
            "docker exec sre-dojo-08-db psql -U audit_app -d orders_audit_db -c \"EXPLAIN ANALYZE SELECT id, customer_code, status, amount_cents, created_at FROM orders_audit WHERE customer_code = 'CUST-0042' ORDER BY created_at DESC LIMIT 20;\"",
        ),
        hints={
            1: (
                "Nivel 1 (Onde olhar): Leia o JSON do HTTP 503 em `/api/orders/search?customer_code=CUST-0042` "
                "e rode `\\d orders_audit` + `EXPLAIN ANALYZE` dentro de `sre-dojo-08-db`."
            ),
            2: (
                "Nivel 2 (Mecanismo falhando): A tabela `orders_audit` possui apenas a PK `id` e nenhum indice "
                "em `customer_code` / `created_at DESC`, forcando `Seq Scan` + `Sort` sobre 30.000 linhas."
            ),
            3: (
                "Nivel 3 (Correcao exata): Crie o indice composto ao vivo via `psql` (ou em `workspace/init.sql` "
                "com `down -v && up -d`): "
                "`CREATE INDEX idx_orders_audit_customer_created ON orders_audit (customer_code, created_at DESC); "
                "ANALYZE orders_audit;`"
            ),
        },
        solution={
            "root_cause": (
                "A consulta filtra por `customer_code = 'CUST-0042'` e ordena por `created_at DESC LIMIT 20`, "
                "mas `orders_audit` so tinha indice na chave primaria `id`. O otimizador do PostgreSQL executava "
                "`Seq Scan` + `Sort` em todas as 30.000 linhas, disparando o guardrail da API (HTTP 503)."
            ),
            "exact_fix": (
                "Criar o indice B-Tree composto `CREATE INDEX idx_orders_audit_customer_created ON orders_audit "
                "(customer_code, created_at DESC);` e atualizar estatisticas com `ANALYZE orders_audit;` "
                "(ao vivo via `docker exec` ou persistido em `incidents/08-postgres-slow-query-index/workspace/init.sql`)."
            ),
            "verification_commands": (
                "docker exec sre-dojo-08-db psql -U audit_app -d orders_audit_db -c \"EXPLAIN ANALYZE SELECT id, customer_code, status, amount_cents, created_at FROM orders_audit WHERE customer_code = 'CUST-0042' ORDER BY created_at DESC LIMIT 20;\"\n"
                "curl -s \"http://127.0.0.1:18108/api/orders/search?customer_code=CUST-0042\"\n"
                "python dojo.py verify 08"
            ),
            "prevention_lesson": (
                "Validar planos `EXPLAIN (ANALYZE, BUFFERS)` em migracoes SQL antes de producao, usar "
                "`CREATE INDEX CONCURRENTLY` em tabelas grandes para evitar lock de escrita e monitorar "
                "`pg_stat_statements` + `pg_stat_user_tables.seq_scan`."
            ),
        },
    ),
    IncidentSpec(
        id="09",
        slug="09-nginx-tls-timeout-413",
        project_name="sre-dojo-09",
        title="Nginx HTTPS Proxy 504 Gateway Timeout + 413 Payload Too Large",
        difficulty="Pleno",
        stack="Nginx TLS + Python API",
        ports=("127.0.0.1:18109",),
        target_url="https://127.0.0.1:18109/api/report",
        alert_ticket=(
            "[P1 | PagerDuty #INC-109] HTTPS Gateway 504 & 413 Errors — reports-edge\n"
            "Servico: reports-edge (Nginx HTTPS 443 -> Python API 8080)\n"
            "Sintoma 1: GET https://127.0.0.1:18109/api/report falha com HTTP 504 Gateway Time-out.\n"
            "Sintoma 2: POST https://127.0.0.1:18109/api/import com payload JSON de 4 KB falha com HTTP 413."
        ),
        starter_commands=(
            "curl -k -i https://127.0.0.1:18109/healthz",
            "curl -k -i https://127.0.0.1:18109/api/report",
            "docker logs --tail 30 sre-dojo-09-nginx",
            "docker logs --tail 30 sre-dojo-09-api",
        ),
        hints={
            1: (
                "Nivel 1 (Onde olhar): Inspecione `docker logs sre-dojo-09-nginx` apos chamar `/api/report` e "
                "revise as diretivas de timeout e tamanho de corpo em `workspace/nginx.conf`."
            ),
            2: (
                "Nivel 2 (Mecanismo falhando): Ha dois limites excessivamente restritivos no Nginx: "
                "`proxy_read_timeout 1s;` corta a resposta de `/api/report` (~1.4s) gerando 504, e "
                "`client_max_body_size 1k;` rejeita payloads de 4 KB em `/api/import` com 413."
            ),
            3: (
                "Nivel 3 (Correcao exata): Em `workspace/nginx.conf`, altere `client_max_body_size 1k;` para "
                "`client_max_body_size 1m;` e `proxy_read_timeout 1s;` para `proxy_read_timeout 10s;`, "
                "e recrie o Nginx com `up -d --force-recreate`."
            ),
        },
        solution={
            "root_cause": (
                "O reverse proxy TLS (`nginx.conf`) estava configurado com `proxy_read_timeout 1s;` — menor que "
                "a latencia legitima de 1.4s do endpoint `/api/report` (gerando HTTP 504) — e com "
                "`client_max_body_size 1k;` — menor que os lotes JSON de 4 KB enviados para `/api/import` (gerando HTTP 413)."
            ),
            "exact_fix": (
                "Em `incidents/09-nginx-tls-timeout-413/workspace/nginx.conf`, ajustar `client_max_body_size 1m;` "
                "e `proxy_read_timeout 10s;` (e `proxy_send_timeout 10s;`) e recriar o container Nginx."
            ),
            "verification_commands": (
                "curl -k -i https://127.0.0.1:18109/api/report\n"
                "docker exec sre-dojo-09-nginx nginx -t\n"
                "python dojo.py verify 09"
            ),
            "prevention_lesson": (
                "Alinhar budgets de timeout ponta-a-ponta (cliente > edge proxy > backend > banco) com margem acima "
                "do p99 real, definir `client_max_body_size` explicitamente por rota de upload e cobrir 504/413 em "
                "testes sinteticos no CI."
            ),
        },
    ),
    IncidentSpec(
        id="10",
        slug="10-prometheus-alertmanager-routing",
        project_name="sre-dojo-10",
        title="Broken Alert Rule Label Matcher & Alertmanager Delivery",
        difficulty="Senior",
        stack="Prometheus + Alertmanager",
        ports=("127.0.0.1:18110", "127.0.0.1:18120"),
        target_url="http://127.0.0.1:18110/alerts",
        alert_ticket=(
            "[P1 | Incident Review #INC-110] Silent Outage — Alert Never Fired or Reached Alertmanager\n"
            "Servico: observability (Prometheus :18110 + Alertmanager :18120 + degraded orders-api)\n"
            "Sintoma: `orders-api` esta degradado (`dojo_service_up == 0`), mas nenhum alerta `OrdersApiDegraded` "
            "esta em estado `firing` no Prometheus nem `active` no Alertmanager."
        ),
        starter_commands=(
            "curl -s http://127.0.0.1:18110/api/v1/alerts",
            "curl -s http://127.0.0.1:18120/api/v2/alerts",
            "curl -s \"http://127.0.0.1:18110/api/v1/query?query=dojo_service_up\"",
            "docker logs --tail 30 sre-dojo-10-prometheus",
        ),
        hints={
            1: (
                "Nivel 1 (Onde olhar): Compare os labels reais retornados por "
                "`/api/v1/query?query=dojo_service_up` com a expressao em `workspace/alert-rules.yml`, e "
                "verifique a secao `alerting.alertmanagers` + logs de envio em `sre-dojo-10-prometheus`."
            ),
            2: (
                "Nivel 2 (Mecanismo falhando): Ha dois erros encadeados: (1) `alert-rules.yml` filtra por "
                "`service=\"orders-api\"`, mas a metrica expoe o label `job=\"orders-api\"`; "
                "(2) `prometheus.yml` tenta enviar alertas para `alertmanager:9099` em vez da porta padrao `9093`."
            ),
            3: (
                "Nivel 3 (Correcao exata): (1) Em `workspace/alert-rules.yml`, corrija `expr` para "
                "`dojo_service_up{job=\"orders-api\"} == 0`; (2) em `workspace/prometheus.yml`, corrija "
                "`targets: [\"alertmanager:9099\"]` para `targets: [\"alertmanager:9093\"]`; recrie o stack."
            ),
        },
        solution={
            "root_cause": (
                "Dupla falha silenciosa no pipeline de alertas: a regra `OrdersApiDegraded` usava o seletor "
                "`service=\"orders-api\"` inexistente (a serie tem `job=\"orders-api\"`), impedindo o disparo no "
                "Prometheus; alem disso, `prometheus.yml` apontava para `alertmanager:9099` em vez de "
                "`alertmanager:9093`, bloqueando a entrega de notificacoes ao Alertmanager."
            ),
            "exact_fix": (
                "Corrigir `expr: dojo_service_up{job=\"orders-api\"} == 0` em "
                "`incidents/10-prometheus-alertmanager-routing/workspace/alert-rules.yml` e "
                "`targets: [\"alertmanager:9093\"]` em `workspace/prometheus.yml`, recriando os containers."
            ),
            "verification_commands": (
                "curl -s http://127.0.0.1:18110/api/v1/alerts\n"
                "curl -s http://127.0.0.1:18120/api/v2/alerts\n"
                "python dojo.py verify 10"
            ),
            "prevention_lesson": (
                "Executar `promtool test rules` (testes unitarios de regras PromQL) e `amtool check-config` no CI, "
                "monitorar a metrica `prometheus_notifications_errors_total` e manter um alerta heartbeat "
                "(Watchdog / DeadMansSwitch) para detectar quebra silenciosa do pipeline de alertas."
            ),
        },
    ),
)

INCIDENTS_BY_ID: dict[str, IncidentSpec] = {spec.id: spec for spec in INCIDENTS}


def resolve_incident(raw_id: str) -> IncidentSpec:
    cleaned = raw_id.strip().lower()
    if cleaned.isdigit():
        cleaned = cleaned.zfill(2)
    if cleaned in INCIDENTS_BY_ID:
        return INCIDENTS_BY_ID[cleaned]
    for spec in INCIDENTS:
        if spec.slug.lower() == cleaned or spec.project_name.lower() == cleaned:
            return spec
    valid = ", ".join(spec.id for spec in INCIDENTS)
    raise ValueError(f"Incidente invalido: '{raw_id}'. Use um dos IDs validos: {valid}.")


def incident_paths(spec: IncidentSpec, incidents_dir: Path = INCIDENTS_DIR) -> tuple[Path, Path, Path]:
    base = incidents_dir / spec.slug
    return base / "broken", base / "fixed", base / "workspace"


def copy_broken_to_workspace(
    spec: IncidentSpec,
    *,
    fresh: bool = False,
    incidents_dir: Path = INCIDENTS_DIR,
) -> Path:
    broken_dir, _, workspace_dir = incident_paths(spec, incidents_dir)
    if not broken_dir.is_dir():
        raise FileNotFoundError(f"Template broken ausente: {broken_dir}")
    if workspace_dir.exists() and fresh:
        shutil.rmtree(workspace_dir)
    if not workspace_dir.exists():
        shutil.copytree(broken_dir, workspace_dir, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"))
    return workspace_dir


def reset_workspace(spec: IncidentSpec, *, incidents_dir: Path = INCIDENTS_DIR) -> Path:
    return copy_broken_to_workspace(spec, fresh=True, incidents_dir=incidents_dir)


def apply_fixed_overlay(spec: IncidentSpec, *, incidents_dir: Path = INCIDENTS_DIR) -> tuple[Path, list[str]]:
    _, fixed_dir, _ = incident_paths(spec, incidents_dir)
    if not fixed_dir.is_dir():
        raise FileNotFoundError(f"Template fixed ausente: {fixed_dir}")
    workspace_dir = copy_broken_to_workspace(spec, fresh=True, incidents_dir=incidents_dir)
    copied: list[str] = []
    for src in sorted(fixed_dir.rglob("*")):
        if src.is_file():
            rel = src.relative_to(fixed_dir)
            dst = workspace_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            copied.append(rel.as_posix())
    return workspace_dir, copied


def load_progress(state_file: Path = STATE_FILE) -> dict[str, Any]:
    if not state_file.is_file():
        return {"incidents": {}}
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("incidents"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"incidents": {}}


def save_progress(progress: dict[str, Any], state_file: Path = STATE_FILE) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="progress.", suffix=".tmp", dir=str(state_file.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(progress, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
        os.replace(tmp_name, state_file)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def record_started(incident_id: str, state_file: Path = STATE_FILE) -> None:
    progress = load_progress(state_file)
    entry = dict(progress["incidents"].get(incident_id, {}))
    entry["started_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    progress["incidents"][incident_id] = entry
    save_progress(progress, state_file)


def record_verification(
    incident_id: str,
    passed: bool,
    state_file: Path = STATE_FILE,
) -> float | None:
    progress = load_progress(state_file)
    entry = dict(progress["incidents"].get(incident_id, {}))
    entry["attempts"] = int(entry.get("attempts", 0)) + 1
    now = datetime.datetime.now(datetime.timezone.utc)
    entry["last_verified_at"] = now.isoformat()
    elapsed: float | None = None
    if passed:
        entry["solved"] = True
        entry["solved_at"] = now.isoformat()
        started_raw = entry.get("started_at")
        if isinstance(started_raw, str):
            try:
                started_dt = datetime.datetime.fromisoformat(started_raw)
                elapsed = round(max(0.0, (now - started_dt).total_seconds()), 1)
                entry["elapsed_seconds"] = elapsed
            except ValueError:
                pass
    progress["incidents"][incident_id] = entry
    save_progress(progress, state_file)
    return elapsed


def http_request(
    method: str,
    url: str,
    json_body: dict[str, Any] | None = None,
    timeout: float = 5.0,
    insecure_tls: bool = False,
) -> HttpResponse:
    data: bytes | None = None
    headers = {"Accept": "application/json"}
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url=url, data=data, headers=headers, method=method.upper())
    ssl_ctx = ssl._create_unverified_context() if insecure_tls else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return HttpResponse(
                status=int(resp.status),
                body=body,
                headers={k.lower(): v for k, v in resp.headers.items()},
                error=None,
            )
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        headers_out = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        status_code = int(exc.code)
        exc.close()
        return HttpResponse(
            status=status_code,
            body=body,
            headers=headers_out,
            error=None,
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return HttpResponse(status=0, body="", headers={}, error=str(exc))


def _http_with_connect_retry(
    http_fn: Callable[..., HttpResponse],
    method: str,
    url: str,
    *,
    json_body: dict[str, Any] | None = None,
    timeout: float = 5.0,
    insecure_tls: bool = False,
    retries: int = 6,
    delay_s: float = 0.5,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> HttpResponse:
    extra_kwargs: dict[str, Any] = {"insecure_tls": True} if insecure_tls else {}
    resp = http_fn(method, url, json_body=json_body, timeout=timeout, **extra_kwargs)
    for _ in range(max(0, retries)):
        if resp.status != 0:
            return resp
        sleep_fn(delay_s)
        resp = http_fn(method, url, json_body=json_body, timeout=timeout, **extra_kwargs)
    return resp


def docker_inspect_container(container_name: str) -> dict[str, Any] | None:
    try:
        proc = subprocess.run(
            ["docker", "inspect", container_name],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        parsed = json.loads(proc.stdout)
        if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
            return parsed[0]
    except json.JSONDecodeError:
        return None
    return None


def verify_01(
    http_fn: Callable[..., HttpResponse] = http_request,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> VerificationReport:
    checks: list[CheckResult] = []

    health_resp = _http_with_connect_retry(
        http_fn, "GET", "http://127.0.0.1:18101/healthz", sleep_fn=sleep_fn
    )
    if health_resp.status == 200:
        checks.append(CheckResult("GET /healthz", True, "HTTP 200 OK"))
    else:
        detail = health_resp.error or f"HTTP {health_resp.status} (esperado 200)"
        checks.append(CheckResult("GET /healthz", False, detail))

    orders_resp = http_fn("GET", "http://127.0.0.1:18101/api/orders", timeout=5.0)
    if orders_resp.status != 200:
        detail = orders_resp.error or f"HTTP {orders_resp.status} (esperado 200)"
        checks.append(CheckResult("GET /api/orders", False, detail))
    else:
        try:
            payload = orders_resp.json()
            orders = payload.get("orders") if isinstance(payload, dict) else None
            if isinstance(orders, list) and len(orders) > 0:
                checks.append(
                    CheckResult("GET /api/orders", True, f"HTTP 200 com {len(orders)} pedidos validos")
                )
            else:
                checks.append(
                    CheckResult("GET /api/orders", False, "JSON sem lista 'orders' nao vazia")
                )
        except json.JSONDecodeError as exc:
            checks.append(CheckResult("GET /api/orders", False, f"JSON invalido: {exc}"))

    return VerificationReport("01", all(c.passed for c in checks), checks)


def verify_02(
    http_fn: Callable[..., HttpResponse] = http_request,
    inspect_fn: Callable[[str], dict[str, Any] | None] = docker_inspect_container,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> VerificationReport:
    checks: list[CheckResult] = []
    inspected = inspect_fn("sre-dojo-02-app")
    container_running = False

    if not inspected:
        checks.append(
            CheckResult("Container hardening (docker inspect)", False, "Container sre-dojo-02-app nao encontrado")
        )
    else:
        state = inspected.get("State", {})
        host_cfg = inspected.get("HostConfig", {})
        cfg = inspected.get("Config", {})

        running = bool(state.get("Running")) and not bool(state.get("Restarting"))
        container_running = running
        readonly_rootfs = bool(host_cfg.get("ReadonlyRootfs"))
        user = str(cfg.get("User", "")).strip()
        non_root = bool(user) and user not in {"0", "root"} and not user.startswith(("0:", "root:"))
        cap_drop = host_cfg.get("CapDrop") or []
        drops_all = any(str(c).upper() == "ALL" for c in cap_drop)

        if running:
            checks.append(CheckResult("Container em execucao", True, "sre-dojo-02-app Running sem CrashLoop"))
        else:
            checks.append(
                CheckResult(
                    "Container em execucao",
                    False,
                    f"Status={state.get('Status')} Running={state.get('Running')} Restarting={state.get('Restarting')}",
                )
            )

        if readonly_rootfs:
            checks.append(CheckResult("Anti-cheat read_only", True, "ReadonlyRootfs=true preservado"))
        else:
            checks.append(
                CheckResult(
                    "Anti-cheat read_only",
                    False,
                    "Seguranca relaxada: read_only precisa permanecer true",
                )
            )

        if non_root:
            checks.append(CheckResult("Anti-cheat non-root", True, f"User={user} preservado"))
        else:
            checks.append(
                CheckResult(
                    "Anti-cheat non-root",
                    False,
                    f"Seguranca relaxada: container nao pode rodar como root (User='{user}')",
                )
            )

        if drops_all:
            checks.append(CheckResult("Anti-cheat cap_drop", True, "cap_drop: [ALL] preservado"))
        else:
            checks.append(
                CheckResult(
                    "Anti-cheat cap_drop",
                    False,
                    f"Seguranca relaxada: cap_drop deve conter ALL (atual={cap_drop})",
                )
            )

    retries = 6 if container_running else 0
    health_resp = _http_with_connect_retry(
        http_fn,
        "GET",
        "http://127.0.0.1:18102/healthz",
        retries=retries,
        sleep_fn=sleep_fn,
    )
    if health_resp.status == 200:
        checks.append(CheckResult("GET /healthz", True, "HTTP 200 OK"))
    else:
        detail = health_resp.error or f"HTTP {health_resp.status} (esperado 200)"
        checks.append(CheckResult("GET /healthz", False, detail))

    probe_name = "dojo-probe-item"
    post_resp = http_fn(
        "POST",
        "http://127.0.0.1:18102/items",
        json_body={"name": probe_name},
        timeout=5.0,
    )
    if post_resp.status in (200, 201):
        checks.append(CheckResult("POST /items", True, f"HTTP {post_resp.status} escrita SQLite OK"))
    else:
        detail = post_resp.error or f"HTTP {post_resp.status} (esperado 200)"
        checks.append(CheckResult("POST /items", False, detail))

    get_resp = http_fn("GET", "http://127.0.0.1:18102/items", timeout=5.0)
    if get_resp.status != 200:
        detail = get_resp.error or f"HTTP {get_resp.status} (esperado 200)"
        checks.append(CheckResult("GET /items", False, detail))
    else:
        try:
            payload = get_resp.json()
            items = payload.get("items") if isinstance(payload, dict) else None
            found = isinstance(items, list) and any(
                isinstance(item, dict) and item.get("name") == probe_name for item in items
            )
            if found:
                checks.append(CheckResult("GET /items", True, f"HTTP 200 com item '{probe_name}' persistido"))
            else:
                checks.append(CheckResult("GET /items", False, f"Item '{probe_name}' nao encontrado em /items"))
        except json.JSONDecodeError as exc:
            checks.append(CheckResult("GET /items", False, f"JSON invalido: {exc}"))

    return VerificationReport("02", all(c.passed for c in checks), checks)


def verify_03(
    http_fn: Callable[..., HttpResponse] = http_request,
    sleep_fn: Callable[[float], None] = time.sleep,
    max_wait_s: float = 12.0,
) -> VerificationReport:
    # Touch app endpoint once (best effort) so request counter is active
    http_fn("GET", "http://127.0.0.1:18113/orders", timeout=3.0)

    attempts = max(1, int(max_wait_s) + 1)
    target_up = False
    target_detail = "Target 'orders-app' nao encontrado no Prometheus"
    query_ok = False
    query_detail = "Query dojo_orders_requests_total nao executada"

    for attempt in range(attempts):
        targets_resp = http_fn("GET", "http://127.0.0.1:18103/api/v1/targets", timeout=5.0)
        if targets_resp.status != 200:
            target_up = False
            target_detail = targets_resp.error or f"HTTP {targets_resp.status} em /api/v1/targets"
        else:
            try:
                tdata = targets_resp.json()
                active = tdata.get("data", {}).get("activeTargets", [])
                matched = [
                    t for t in active
                    if isinstance(t, dict) and t.get("labels", {}).get("job") == "orders-app"
                ]
                if not matched:
                    target_up = False
                    target_detail = "Job 'orders-app' ausente em activeTargets"
                else:
                    target = matched[0]
                    health = str(target.get("health", "unknown")).lower()
                    scrape_url = target.get("scrapeUrl", "")
                    last_err = target.get("lastError", "")
                    if health == "up":
                        target_up = True
                        target_detail = f"Job orders-app health=up ({scrape_url})"
                    else:
                        target_up = False
                        target_detail = (
                            f"Job orders-app health={health} scrapeUrl={scrape_url} "
                            f"lastError='{last_err}'"
                        )
            except (json.JSONDecodeError, AttributeError) as exc:
                target_up = False
                target_detail = f"Resposta invalida de /api/v1/targets: {exc}"

        query_resp = http_fn(
            "GET",
            "http://127.0.0.1:18103/api/v1/query?query=dojo_orders_requests_total",
            timeout=5.0,
        )
        if query_resp.status != 200:
            query_ok = False
            query_detail = query_resp.error or f"HTTP {query_resp.status} em /api/v1/query"
        else:
            try:
                qdata = query_resp.json()
                result = qdata.get("data", {}).get("result", [])
                if qdata.get("status") == "success" and isinstance(result, list) and len(result) > 0:
                    val = result[0].get("value", [None, "?"])
                    query_ok = True
                    query_detail = f"Metrica dojo_orders_requests_total presente (valor={val[-1]})"
                else:
                    query_ok = False
                    query_detail = "Query dojo_orders_requests_total retornou lista vazia"
            except (json.JSONDecodeError, AttributeError, IndexError) as exc:
                query_ok = False
                query_detail = f"Resposta invalida de /api/v1/query: {exc}"

        if target_up and query_ok:
            break
        if attempt < attempts - 1:
            sleep_fn(1.0)

    checks = [
        CheckResult("Prometheus target orders-app UP", target_up, target_detail),
        CheckResult("PromQL dojo_orders_requests_total", query_ok, query_detail),
    ]
    return VerificationReport("03", all(c.passed for c in checks), checks)


def verify_04(
    http_fn: Callable[..., HttpResponse] = http_request,
    inspect_fn: Callable[[str], dict[str, Any] | None] = docker_inspect_container,
    sleep_fn: Callable[[float], None] = time.sleep,
    max_wait_s: float = 12.0,
) -> VerificationReport:
    checks: list[CheckResult] = []

    secure_resp = _http_with_connect_retry(
        http_fn, "GET", "http://127.0.0.1:18104/api/secure", sleep_fn=sleep_fn
    )
    if secure_resp.status != 200:
        detail = secure_resp.error or f"HTTP {secure_resp.status} (esperado 200) body={secure_resp.body[:160]}"
        checks.append(CheckResult("GET /api/secure (X-Forwarded-Proto)", False, detail))
    else:
        try:
            payload = secure_resp.json()
            if isinstance(payload, dict) and payload.get("tls_terminated_at_proxy") is True:
                checks.append(
                    CheckResult(
                        "GET /api/secure (X-Forwarded-Proto)",
                        True,
                        "HTTP 200 com tls_terminated_at_proxy=true",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "GET /api/secure (X-Forwarded-Proto)",
                        False,
                        f"Esperado tls_terminated_at_proxy=true, recebido={payload}",
                    )
                )
        except json.JSONDecodeError as exc:
            checks.append(CheckResult("GET /api/secure (X-Forwarded-Proto)", False, f"JSON invalido: {exc}"))

    health_resp = http_fn("GET", "http://127.0.0.1:18104/healthz", timeout=5.0)
    if health_resp.status == 200:
        checks.append(CheckResult("GET /healthz via proxy", True, "HTTP 200 OK"))
    else:
        detail = health_resp.error or f"HTTP {health_resp.status} (esperado 200)"
        checks.append(CheckResult("GET /healthz via proxy", False, detail))

    attempts = max(1, int(max_wait_s) + 1)
    health_ok = False
    health_detail = "Container sre-dojo-04-api nao encontrado"

    for attempt in range(attempts):
        inspected = inspect_fn("sre-dojo-04-api")
        if not inspected:
            health_ok = False
            health_detail = "Container sre-dojo-04-api nao encontrado"
            break
        state = inspected.get("State", {})
        health = state.get("Health")
        if not isinstance(health, dict):
            health_ok = False
            health_detail = "Healthcheck ausente no container sre-dojo-04-api"
            break
        status = str(health.get("Status", "none")).lower()
        if status == "healthy" and bool(state.get("Running")):
            health_ok = True
            health_detail = "Container sre-dojo-04-api health=healthy"
            break
        if status == "unhealthy":
            logs = health.get("Log") or []
            last_out = str(logs[-1].get("Output", "")).strip() if logs else ""
            health_ok = False
            health_detail = f"Container sre-dojo-04-api health=unhealthy ({last_out[:140]})"
            break
        health_detail = f"Container sre-dojo-04-api health={status} (aguardando conclusao)"
        if attempt < attempts - 1:
            sleep_fn(1.0)

    checks.append(CheckResult("Docker healthcheck sre-dojo-04-api", health_ok, health_detail))
    return VerificationReport("04", all(c.passed for c in checks), checks)


def verify_05(
    http_fn: Callable[..., HttpResponse] = http_request,
    sleep_fn: Callable[[float], None] = time.sleep,
    concurrency: int = 12,
) -> VerificationReport:
    checks: list[CheckResult] = []

    ready = _http_with_connect_retry(
        http_fn, "GET", "http://127.0.0.1:18105/healthz", sleep_fn=sleep_fn
    )
    if ready.status != 200:
        detail = ready.error or f"HTTP {ready.status} em /healthz"
        checks.append(CheckResult("GET /healthz", False, detail))
        return VerificationReport("05", False, checks)

    def _post_event(idx: int) -> HttpResponse:
        return http_fn(
            "POST",
            "http://127.0.0.1:18105/events",
            json_body={"event": f"dojo-concurrent-{idx}", "seq": idx},
            timeout=10.0,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        results = list(pool.map(_post_event, range(concurrency)))

    ok_count = sum(1 for r in results if r.status == 201)
    failures = [
        r.error or f"HTTP {r.status}: {r.body[:100]}"
        for r in results
        if r.status != 201
    ]
    if ok_count == concurrency:
        checks.append(
            CheckResult(
                f"Carga concorrente ({concurrency}x POST /events)",
                True,
                f"{ok_count}/{concurrency} retornaram HTTP 201 com 0 erros de lock",
            )
        )
    else:
        sample = "; ".join(failures[:3])
        checks.append(
            CheckResult(
                f"Carga concorrente ({concurrency}x POST /events)",
                False,
                f"Apenas {ok_count}/{concurrency} retornaram HTTP 201. Amostra: {sample}",
            )
        )

    stats_resp = http_fn("GET", "http://127.0.0.1:18105/stats", timeout=5.0)
    if stats_resp.status != 200:
        detail = stats_resp.error or f"HTTP {stats_resp.status} em /stats"
        checks.append(CheckResult("GET /stats (journal_mode=wal)", False, detail))
    else:
        try:
            stats = stats_resp.json()
            mode = str(stats.get("journal_mode", "")).lower()
            busy_ms = int(stats.get("busy_timeout_ms", 0))
            if mode == "wal":
                checks.append(
                    CheckResult(
                        "GET /stats (journal_mode=wal)",
                        True,
                        f"journal_mode=wal, busy_timeout_ms={busy_ms}, events={stats.get('events_count')}",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "GET /stats (journal_mode=wal)",
                        False,
                        f"Esperado journal_mode='wal', atual='{mode}' (busy_timeout_ms={busy_ms})",
                    )
                )
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            checks.append(CheckResult("GET /stats (journal_mode=wal)", False, f"JSON invalido: {exc}"))

    return VerificationReport("05", all(c.passed for c in checks), checks)


def verify_06(
    http_fn: Callable[..., HttpResponse] = http_request,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> VerificationReport:
    checks: list[CheckResult] = []

    read_resp = _http_with_connect_retry(
        http_fn, "GET", "http://127.0.0.1:18106/pedidos/1001", sleep_fn=sleep_fn
    )
    if read_resp.status != 200:
        detail = read_resp.error or f"HTTP {read_resp.status} (esperado 200) body={read_resp.body[:160]}"
        checks.append(CheckResult("GET /pedidos/1001 (leitura EM_SEPARACAO)", False, detail))
    else:
        try:
            payload = read_resp.json()
            if isinstance(payload, dict) and payload.get("status") == "EM_SEPARACAO":
                checks.append(
                    CheckResult(
                        "GET /pedidos/1001 (leitura EM_SEPARACAO)",
                        True,
                        f"HTTP 200 status=EM_SEPARACAO (app_version={payload.get('app_version')})",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "GET /pedidos/1001 (leitura EM_SEPARACAO)",
                        False,
                        f"Status inesperado no JSON: {payload}",
                    )
                )
        except json.JSONDecodeError as exc:
            checks.append(CheckResult("GET /pedidos/1001 (leitura EM_SEPARACAO)", False, f"JSON invalido: {exc}"))

    write_resp = http_fn(
        "POST",
        "http://127.0.0.1:18106/pedidos/1002/status",
        json_body={"status": "EM_SEPARACAO"},
        timeout=5.0,
    )
    if write_resp.status == 400:
        checks.append(
            CheckResult(
                "POST /pedidos/1002/status (bloqueio feature flag)",
                True,
                "HTTP 400 — escrita de EM_SEPARACAO bloqueada corretamente",
            )
        )
    else:
        detail = write_resp.error or f"HTTP {write_resp.status} (esperado 400) body={write_resp.body[:160]}"
        checks.append(CheckResult("POST /pedidos/1002/status (bloqueio feature flag)", False, detail))

    check_1002 = http_fn("GET", "http://127.0.0.1:18106/pedidos/1002", timeout=5.0)
    if check_1002.status == 200:
        try:
            p1002 = check_1002.json()
            if isinstance(p1002, dict) and p1002.get("status") != "EM_SEPARACAO":
                checks.append(
                    CheckResult(
                        "Integridade pedido #1002",
                        True,
                        f"Pedido #1002 preservado com status={p1002.get('status')}",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "Integridade pedido #1002",
                        False,
                        f"Pedido #1002 foi mutado indevidamente para {p1002}",
                    )
                )
        except json.JSONDecodeError as exc:
            checks.append(CheckResult("Integridade pedido #1002", False, f"JSON invalido: {exc}"))
    else:
        detail = check_1002.error or f"HTTP {check_1002.status}"
        checks.append(CheckResult("Integridade pedido #1002", False, detail))

    return VerificationReport("06", all(c.passed for c in checks), checks)


def verify_07(
    http_fn: Callable[..., HttpResponse] = http_request,
    sleep_fn: Callable[[float], None] = time.sleep,
    max_wait_s: float = 12.0,
) -> VerificationReport:
    checks: list[CheckResult] = []
    transient_markers = (
        "starting up",
        "connection refused",
        "could not connect",
        "not yet accepting connections",
        "shutting down",
    )

    attempts = max(1, int(max_wait_s) + 1)
    ready_resp = HttpResponse(0, "", {}, error="not attempted")
    for attempt in range(attempts):
        ready_resp = http_fn("GET", "http://127.0.0.1:18107/readyz", timeout=5.0)
        if ready_resp.status == 200:
            break
        body_lower = ready_resp.body.lower()
        is_transient = ready_resp.status == 0 or (
            ready_resp.status == 503 and any(m in body_lower for m in transient_markers)
        )
        if not is_transient:
            break
        if attempt < attempts - 1:
            sleep_fn(1.0)

    if ready_resp.status != 200:
        detail = ready_resp.error or f"HTTP {ready_resp.status} (esperado 200) body={ready_resp.body[:180]}"
        checks.append(CheckResult("GET /readyz (PostgreSQL auth)", False, detail))
    else:
        try:
            rdata = ready_resp.json()
            if isinstance(rdata, dict) and rdata.get("database") == "ok":
                checks.append(
                    CheckResult(
                        "GET /readyz (PostgreSQL auth)",
                        True,
                        f"HTTP 200 database=ok ({rdata.get('connection', 'connected')})",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "GET /readyz (PostgreSQL auth)",
                        False,
                        f"Esperado database='ok', recebido={rdata}",
                    )
                )
        except json.JSONDecodeError as exc:
            checks.append(CheckResult("GET /readyz (PostgreSQL auth)", False, f"JSON invalido: {exc}"))

    orders_resp = http_fn("GET", "http://127.0.0.1:18107/api/orders", timeout=5.0)
    if orders_resp.status != 200:
        detail = orders_resp.error or f"HTTP {orders_resp.status} (esperado 200) body={orders_resp.body[:180]}"
        checks.append(CheckResult("GET /api/orders (>= 5 pedidos)", False, detail))
    else:
        try:
            odata = orders_resp.json()
            orders = odata.get("orders") if isinstance(odata, dict) else None
            if isinstance(orders, list) and len(orders) >= 5:
                checks.append(
                    CheckResult(
                        "GET /api/orders (>= 5 pedidos)",
                        True,
                        f"HTTP 200 com {len(orders)} pedidos retornados do PostgreSQL",
                    )
                )
            else:
                count = len(orders) if isinstance(orders, list) else 0
                checks.append(
                    CheckResult(
                        "GET /api/orders (>= 5 pedidos)",
                        False,
                        f"Esperado >= 5 pedidos em 'orders', recebido={count}",
                    )
                )
        except json.JSONDecodeError as exc:
            checks.append(CheckResult("GET /api/orders (>= 5 pedidos)", False, f"JSON invalido: {exc}"))

    return VerificationReport("07", all(c.passed for c in checks), checks)


def verify_08(
    http_fn: Callable[..., HttpResponse] = http_request,
    sleep_fn: Callable[[float], None] = time.sleep,
    max_wait_s: float = 20.0,
) -> VerificationReport:
    checks: list[CheckResult] = []
    attempts = max(1, int(max_wait_s) + 1)
    ready_ok = False
    ready_detail = "GET /readyz nao respondeu"

    for attempt in range(attempts):
        ready_resp = http_fn("GET", "http://127.0.0.1:18108/readyz", timeout=5.0)
        if ready_resp.status == 200:
            try:
                rdata = ready_resp.json()
                if isinstance(rdata, dict) and rdata.get("database") == "ok":
                    ready_ok = True
                    ready_detail = f"HTTP 200 database=ok (rows={rdata.get('rows', '?')})"
                    break
                ready_detail = f"HTTP 200 sem database='ok': {rdata}"
            except json.JSONDecodeError as exc:
                ready_detail = f"JSON invalido em /readyz: {exc}"
        else:
            ready_detail = ready_resp.error or f"HTTP {ready_resp.status} body={ready_resp.body[:140]}"
        if attempt < attempts - 1:
            sleep_fn(1.0)

    checks.append(CheckResult("GET /readyz (PostgreSQL seeded)", ready_ok, ready_detail))
    if not ready_ok:
        return VerificationReport("08", False, checks)

    search_resp = http_fn(
        "GET",
        "http://127.0.0.1:18108/api/orders/search?customer_code=CUST-0042",
        timeout=10.0,
    )
    if search_resp.status != 200:
        detail = search_resp.error or f"HTTP {search_resp.status} (esperado 200) body={search_resp.body[:200]}"
        checks.append(CheckResult("GET /api/orders/search (Index Scan)", False, detail))
    else:
        try:
            sdata = search_resp.json()
            uses_index = isinstance(sdata, dict) and sdata.get("plan_uses_index") is True
            no_seq = isinstance(sdata, dict) and sdata.get("has_seq_scan") is False
            orders = sdata.get("orders") if isinstance(sdata, dict) else None
            has_orders = isinstance(orders, list) and len(orders) > 0
            if uses_index and no_seq and has_orders:
                checks.append(
                    CheckResult(
                        "GET /api/orders/search (Index Scan)",
                        True,
                        f"HTTP 200 plan_uses_index=True, has_seq_scan=False, "
                        f"orders={len(orders)}, exec={sdata.get('execution_time_ms')}ms",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "GET /api/orders/search (Index Scan)",
                        False,
                        f"Plano invalido: plan_uses_index={sdata.get('plan_uses_index')}, "
                        f"has_seq_scan={sdata.get('has_seq_scan')}, orders={len(orders) if isinstance(orders, list) else 0}",
                    )
                )
        except json.JSONDecodeError as exc:
            checks.append(CheckResult("GET /api/orders/search (Index Scan)", False, f"JSON invalido: {exc}"))

    return VerificationReport("08", all(c.passed for c in checks), checks)


def verify_09(
    http_fn: Callable[..., HttpResponse] = http_request,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> VerificationReport:
    checks: list[CheckResult] = []

    report_resp = _http_with_connect_retry(
        http_fn,
        "GET",
        "https://127.0.0.1:18109/api/report",
        timeout=10.0,
        insecure_tls=True,
        sleep_fn=sleep_fn,
    )
    if report_resp.status != 200:
        detail = report_resp.error or f"HTTP {report_resp.status} (esperado 200; verifique proxy_read_timeout)"
        checks.append(CheckResult("HTTPS GET /api/report (timeout)", False, detail))
    else:
        try:
            rdata = report_resp.json()
            if isinstance(rdata, dict) and rdata.get("report") == "ready":
                checks.append(
                    CheckResult(
                        "HTTPS GET /api/report (timeout)",
                        True,
                        f"HTTP 200 report=ready (duration_s={rdata.get('duration_s')})",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "HTTPS GET /api/report (timeout)",
                        False,
                        f"Esperado report='ready', recebido={rdata}",
                    )
                )
        except json.JSONDecodeError as exc:
            checks.append(CheckResult("HTTPS GET /api/report (timeout)", False, f"JSON invalido: {exc}"))

    import_payload = {"batch": "dojo-09", "data": "x" * 4064}
    import_resp = http_fn(
        "POST",
        "https://127.0.0.1:18109/api/import",
        json_body=import_payload,
        timeout=10.0,
        insecure_tls=True,
    )
    if import_resp.status != 201:
        detail = import_resp.error or f"HTTP {import_resp.status} (esperado 201; verifique client_max_body_size)"
        checks.append(CheckResult("HTTPS POST /api/import (4KB JSON)", False, detail))
    else:
        try:
            idata = import_resp.json()
            imported_bytes = int(idata.get("imported_bytes", 0)) if isinstance(idata, dict) else 0
            if imported_bytes >= 4000:
                checks.append(
                    CheckResult(
                        "HTTPS POST /api/import (4KB JSON)",
                        True,
                        f"HTTP 201 imported_bytes={imported_bytes}",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "HTTPS POST /api/import (4KB JSON)",
                        False,
                        f"Esperado imported_bytes >= 4000, recebido={imported_bytes}",
                    )
                )
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            checks.append(CheckResult("HTTPS POST /api/import (4KB JSON)", False, f"JSON invalido: {exc}"))

    return VerificationReport("09", all(c.passed for c in checks), checks)


def verify_10(
    http_fn: Callable[..., HttpResponse] = http_request,
    sleep_fn: Callable[[float], None] = time.sleep,
    max_wait_s: float = 15.0,
) -> VerificationReport:
    attempts = max(1, int(max_wait_s) + 1)
    prom_firing = False
    prom_detail = "Alerta OrdersApiDegraded nao encontrado no Prometheus"
    am_active = False
    am_detail = "Alerta OrdersApiDegraded nao encontrado no Alertmanager"

    for attempt in range(attempts):
        prom_resp = http_fn("GET", "http://127.0.0.1:18110/api/v1/alerts", timeout=5.0)
        if prom_resp.status != 200:
            prom_firing = False
            prom_detail = prom_resp.error or f"HTTP {prom_resp.status} em Prometheus /api/v1/alerts"
        else:
            try:
                pdata = prom_resp.json()
                alerts = pdata.get("data", {}).get("alerts", [])
                matched = [
                    a
                    for a in alerts
                    if isinstance(a, dict) and a.get("labels", {}).get("alertname") == "OrdersApiDegraded"
                ]
                firing = [a for a in matched if str(a.get("state", "")).lower() == "firing"]
                if firing:
                    prom_firing = True
                    prom_detail = "OrdersApiDegraded state=firing no Prometheus"
                elif matched:
                    prom_firing = False
                    prom_detail = f"OrdersApiDegraded state={matched[0].get('state')} (esperado firing)"
                else:
                    prom_firing = False
                    prom_detail = "Nenhum alerta OrdersApiDegraded ativo no Prometheus (verifique label matcher)"
            except (json.JSONDecodeError, AttributeError) as exc:
                prom_firing = False
                prom_detail = f"Resposta invalida do Prometheus /api/v1/alerts: {exc}"

        am_resp = http_fn("GET", "http://127.0.0.1:18120/api/v2/alerts", timeout=5.0)
        if am_resp.status != 200:
            am_active = False
            am_detail = am_resp.error or f"HTTP {am_resp.status} em Alertmanager /api/v2/alerts"
        else:
            try:
                am_alerts = am_resp.json()
                if not isinstance(am_alerts, list):
                    am_active = False
                    am_detail = f"Esperado lista JSON em Alertmanager /api/v2/alerts, recebido {type(am_alerts).__name__}"
                else:
                    matched_am = [
                        a
                        for a in am_alerts
                        if isinstance(a, dict) and a.get("labels", {}).get("alertname") == "OrdersApiDegraded"
                    ]
                    active_am = [
                        a
                        for a in matched_am
                        if str(a.get("status", {}).get("state", "")).lower() == "active"
                    ]
                    if active_am:
                        am_active = True
                        am_detail = "OrdersApiDegraded status.state=active recebido no Alertmanager"
                    elif matched_am:
                        am_active = False
                        st = matched_am[0].get("status", {}).get("state")
                        am_detail = f"OrdersApiDegraded no Alertmanager com status.state={st} (esperado active)"
                    else:
                        am_active = False
                        am_detail = "Alertmanager nao recebeu OrdersApiDegraded (verifique porta alertmanagers em prometheus.yml)"
            except (json.JSONDecodeError, AttributeError) as exc:
                am_active = False
                am_detail = f"Resposta invalida do Alertmanager /api/v2/alerts: {exc}"

        if prom_firing and am_active:
            break
        if attempt < attempts - 1:
            sleep_fn(1.0)

    checks = [
        CheckResult("Prometheus alert OrdersApiDegraded firing", prom_firing, prom_detail),
        CheckResult("Alertmanager OrdersApiDegraded active", am_active, am_detail),
    ]
    return VerificationReport("10", all(c.passed for c in checks), checks)


VERIFIERS: dict[str, Callable[[], VerificationReport]] = {
    "01": verify_01,
    "02": verify_02,
    "03": verify_03,
    "04": verify_04,
    "05": verify_05,
    "06": verify_06,
    "07": verify_07,
    "08": verify_08,
    "09": verify_09,
    "10": verify_10,
}


def run_docker_command(cmd: list[str]) -> int:
    print(f"$ {' '.join(cmd)}", flush=True)
    try:
        proc = subprocess.run(cmd, check=False)
        return int(proc.returncode)
    except FileNotFoundError:
        print("[FAIL] Comando 'docker' nao encontrado no PATH. Verifique se o Docker esta instalado e em execucao.", file=sys.stderr)
        return 127


def cmd_list(_args: argparse.Namespace) -> int:
    progress = load_progress()
    records = progress.get("incidents", {})
    header = f"{'ID':<4} {'NIVEL':<13} {'STACK':<28} {'PORTA(S)':<34} {'STATUS':<14} {'CENARIO'}"
    print("SRE Incident Dojo — Catalogo de Incidentes")
    print("=" * len(header))
    print(header)
    print("-" * len(header))

    solved_count = 0
    for spec in INCIDENTS:
        rec = records.get(spec.id, {})
        is_solved = bool(rec.get("solved"))
        if is_solved:
            solved_count += 1
            elapsed = rec.get("elapsed_seconds")
            status = f"[SOLVED {elapsed}s]" if elapsed is not None else "[SOLVED]"
        else:
            status = "[PENDING]"
        ports_str = ", ".join(spec.ports)
        print(
            f"{spec.id:<4} {spec.difficulty:<13} {spec.stack:<28} "
            f"{ports_str:<34} {status:<14} {spec.title}"
        )

    print("-" * len(header))
    print(f"Progresso: {solved_count}/{len(INCIDENTS)} resolvidos (.state/progress.json)")
    return 0


def cmd_start(args: argparse.Namespace) -> int:
    spec = resolve_incident(args.id)
    workspace_dir = copy_broken_to_workspace(spec, fresh=bool(args.fresh))
    compose_file = workspace_dir / "compose.yaml"

    if args.fresh:
        run_docker_command(
            [
                "docker",
                "compose",
                "-p",
                spec.project_name,
                "-f",
                str(compose_file),
                "down",
                "-v",
                "--remove-orphans",
            ]
        )

    rc = run_docker_command(
        [
            "docker",
            "compose",
            "-p",
            spec.project_name,
            "-f",
            str(compose_file),
            "up",
            "-d",
            "--build",
            "--force-recreate",
        ]
    )
    if rc != 0:
        print(f"[FAIL] Falha ao subir stack do incidente {spec.id} (exit={rc}).", file=sys.stderr)
        return rc

    record_started(spec.id)

    print()
    print("=" * 72)
    print(f"INCIDENTE {spec.id} INICIADO — {spec.title}")
    print("=" * 72)
    print(spec.alert_ticket)
    print("-" * 72)
    print(f"URL alvo:          {spec.target_url}")
    print(f"Portas locais:     {', '.join(spec.ports)}")
    print(f"Workspace editavel: {workspace_dir}")
    print()
    print("Comandos iniciais de diagnostico:")
    for cmd in spec.starter_commands:
        print(f"  {cmd}")
    print()
    print("Quando aplicar sua correcao no workspace, recrie o stack e valide com:")
    print(f"  docker compose -p {spec.project_name} -f \"{compose_file}\" up -d --build --force-recreate")
    print(f"  python dojo.py verify {spec.id}")
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    progress = load_progress()
    records = progress.get("incidents", {})
    solved = sum(1 for spec in INCIDENTS if records.get(spec.id, {}).get("solved"))

    print(f"SRE Incident Dojo — Status ({solved}/{len(INCIDENTS)} resolvidos)")
    print("-" * 72)
    rc = run_docker_command(
        [
            "docker",
            "ps",
            "-a",
            "--filter",
            "name=sre-dojo-",
            "--format",
            "table {{.Names}}\t{{.Status}}\t{{.Ports}}",
        ]
    )
    return rc


def cmd_hint(args: argparse.Namespace) -> int:
    spec = resolve_incident(args.id)
    level = int(args.level)
    if level not in spec.hints:
        print("[FAIL] Nivel de dica deve ser 1, 2 ou 3.", file=sys.stderr)
        return 2
    print(f"[HINT {spec.id} | Nivel {level}/3] {spec.title}")
    print("-" * 72)
    print(spec.hints[level])
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    spec = resolve_incident(args.id)
    verifier = VERIFIERS[spec.id]
    report = verifier()
    elapsed = record_verification(spec.id, report.passed)

    print(f"Verificacao do Incidente {spec.id} — {spec.title}")
    print("-" * 72)
    for check in report.checks:
        tag = "[PASS]" if check.passed else "[FAIL]"
        print(f"{tag} {check.name}: {check.detail}")
    print("-" * 72)
    if report.passed:
        suffix = f" em {elapsed}s" if elapsed is not None else ""
        print(f"[SOLVED] Incidente {spec.id} resolvido com sucesso{suffix}!")
        return 0
    print(f"[FAIL] Incidente {spec.id} ainda apresenta falhas. Revise os diagnosticos acima.")
    return 1


def cmd_solution(args: argparse.Namespace) -> int:
    spec = resolve_incident(args.id)
    sol = spec.solution
    print("=" * 72)
    print(f"POST-MORTEM / SOLUCAO — INCIDENTE {spec.id}: {spec.title}")
    print("=" * 72)
    print("\n1. Causa Raiz (Staff SRE):")
    print(sol["root_cause"])
    print("\n2. Correcao Minima Exata:")
    print(sol["exact_fix"])
    print("\n3. Comandos de Verificacao:")
    print(sol["verification_commands"])
    print("\n4. Licao de Prevencao em Producao:")
    print(sol["prevention_lesson"])
    return 0


def cmd_reset(args: argparse.Namespace) -> int:
    spec = resolve_incident(args.id)
    workspace_dir = reset_workspace(spec)
    print(f"[INFO] Workspace do incidente {spec.id} restaurado para o estado quebrado em: {workspace_dir}")
    print(f"Execute `python dojo.py start {spec.id}` para recriar os containers no estado quebrado.")
    return 0


def cmd_apply_fix(args: argparse.Namespace) -> int:
    spec = resolve_incident(args.id)
    if not args.confirm:
        print(
            "[WARN] Modo SPOILER/SELF-TEST: passe `--confirm` para sobrescrever workspace/ "
            f"com a solucao de referencia do incidente {spec.id}.",
            file=sys.stderr,
        )
        return 2
    workspace_dir, copied = apply_fixed_overlay(spec)
    compose_file = workspace_dir / "compose.yaml"
    print(f"[INFO] Patch de referencia aplicado em {workspace_dir}: {', '.join(copied)}")
    down_rc = run_docker_command(
        [
            "docker",
            "compose",
            "-p",
            spec.project_name,
            "-f",
            str(compose_file),
            "down",
            "-v",
            "--remove-orphans",
        ]
    )
    if down_rc != 0:
        print(
            f"[WARN] Aviso ao executar down -v antes de recriar incidente {spec.id} (exit={down_rc}); continuando com up.",
            file=sys.stderr,
        )
    rc = run_docker_command(
        [
            "docker",
            "compose",
            "-p",
            spec.project_name,
            "-f",
            str(compose_file),
            "up",
            "-d",
            "--build",
            "--force-recreate",
        ]
    )
    if rc != 0:
        print(f"[FAIL] Falha ao recriar containers corrigidos para incidente {spec.id}.", file=sys.stderr)
        return rc
    print(f"[INFO] Stack {spec.project_name} recriado com a correcao de referencia. Execute `python dojo.py verify {spec.id}`.")
    return 0


def cmd_clean(args: argparse.Namespace) -> int:
    targets = [resolve_incident(args.id)] if args.id else list(INCIDENTS)
    overall_rc = 0
    for spec in targets:
        broken_dir, _, workspace_dir = incident_paths(spec)
        compose_file = workspace_dir / "compose.yaml"
        if not compose_file.is_file():
            compose_file = broken_dir / "compose.yaml"
        rc = run_docker_command(
            [
                "docker",
                "compose",
                "-p",
                spec.project_name,
                "-f",
                str(compose_file),
                "down",
                "-v",
                "--remove-orphans",
            ]
        )
        if rc != 0:
            overall_rc = rc
    return overall_rc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dojo.py",
        description="SRE Incident Dojo — 10 cenarios reais de break-fix offline em Docker Compose.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="Lista todos os incidentes, portas e status de resolucao.")
    p_list.set_defaults(func=cmd_list)

    p_start = sub.add_parser("start", help="Inicializa workspace e sobe o incidente quebrado no Docker.")
    p_start.add_argument("id", help="ID do incidente (01..10).")
    p_start.add_argument(
        "--fresh",
        action="store_true",
        help="Sobrescreve workspace/ a partir de broken/ antes de subir os containers.",
    )
    p_start.set_defaults(func=cmd_start)

    p_status = sub.add_parser("status", help="Exibe containers sre-dojo-* ativos e contagem de resolvidos.")
    p_status.set_defaults(func=cmd_status)

    p_hint = sub.add_parser("hint", help="Exibe dica progressiva (nivel 1, 2 ou 3) sem estragar o treino.")
    p_hint.add_argument("id", help="ID do incidente (01..10).")
    p_hint.add_argument(
        "--level",
        "-l",
        type=int,
        choices=(1, 2, 3),
        default=1,
        help="Nivel da dica: 1=onde olhar, 2=mecanismo falhando, 3=correcao exata.",
    )
    p_hint.set_defaults(func=cmd_hint)

    p_verify = sub.add_parser("verify", help="Executa checks reais no incidente e registra progresso.")
    p_verify.add_argument("id", help="ID do incidente (01..10).")
    p_verify.set_defaults(func=cmd_verify)

    p_solution = sub.add_parser("solution", help="Exibe causa raiz, correcao e prevencao (Staff SRE).")
    p_solution.add_argument("id", help="ID do incidente (01..10).")
    p_solution.set_defaults(func=cmd_solution)

    p_reset = sub.add_parser("reset", help="Restaura workspace/ exatamente a partir de broken/.")
    p_reset.add_argument("id", help="ID do incidente (01..10).")
    p_reset.set_defaults(func=cmd_reset)

    p_apply = sub.add_parser(
        "apply-fix",
        help="[SPOILER / SELF-TEST] Aplica fixed/ em workspace/ e recria containers para validacao automatizada.",
    )
    p_apply.add_argument("id", help="ID do incidente (01..10).")
    p_apply.add_argument(
        "--confirm",
        action="store_true",
        help="Confirmacao obrigatoria para aplicar a correcao de referencia (modo spoiler/self-test).",
    )
    p_apply.set_defaults(func=cmd_apply_fix)

    p_clean = sub.add_parser("clean", help="Derruba containers, redes e volumes de um ou todos os incidentes.")
    p_clean.add_argument("id", nargs="?", default=None, help="ID opcional do incidente (omite para limpar todos).")
    p_clean.set_defaults(func=cmd_clean)

    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ValueError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
