# SRE Incident Dojo

[![SRE Incident Dojo CI](https://github.com/Gnichet5/sre-incident-dojo/actions/workflows/sre-dojo-ci.yml/badge.svg)](https://github.com/Gnichet5/sre-incident-dojo/actions/workflows/sre-dojo-ci.yml)

Laboratório prático **break-fix** em Docker Compose com **10 incidentes reais de produção** (Nginx, Docker Hardening, Prometheus, Alertmanager, SQLite concorrente, PostgreSQL 16 e rollbacks de contrato) controlado por uma CLI Python **zero dependências externas** (`stdlib only`).

> [!IMPORTANT]
> **Laboratório local reproduzível a custo $0:** todos os 10 incidentes sobem localmente em containers oficiais pinados (`127.0.0.1` loopback-only), sem conta em nuvem e sem `pip install`. Cada cenário é validado automaticamente no GitHub Actions em containers Linux reais — provando tanto que o estado quebrado **falha** no `verify` quanto que a correção de referência **passa** no `verify`.

---

## Arquitetura do Loop Break-Fix

```mermaid
flowchart LR
    A["python dojo.py start ID"] --> B["Containers Reais Quebrados (127.0.0.1)"]
    B --> C["Diagnóstico ao Vivo (docker logs / curl / psql / EXPLAIN ANALYZE)"]
    C --> D["Editar workspace/ e recriar stack"]
    D --> E{"python dojo.py verify ID"}
    E -- "FAIL (exit 1)" --> C
    E -- "PASS (exit 0)" --> F["Progresso salvo em .state/progress.json"]
    F --> G["python dojo.py clean ID"]
```

Cada cenário em `incidents/<slug>/` separa estritamente:
- `broken/`: template imutável do incidente quebrado (100% autocontido).
- `fixed/`: patch mínimo de referência usado em `apply-fix --confirm` e no CI E2E.
- `workspace/` *(ignorado no Git)*: cópia editável onde você aplica a correção e recria o stack.

---

## Catálogo de Incidentes (01–10)

| ID | Cenário | Nível | Stack | Porta Local | Sintoma Real | Competência SRE Treinada |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `01` | Nginx 502 Bad Gateway (Upstream Port Mismatch) | Júnior | Nginx + Python API | `127.0.0.1:18101` | `HTTP 502 Bad Gateway` em `/api/orders` e `/healthz` | Reverse proxy, redes Docker, diagnóstico `Connection refused` / 5xx |
| `02` | Container CrashLoop (Read-Only RootFS & Non-Root UID 10001) | Pleno | Docker Hardening + SQLite | `127.0.0.1:18102` | CrashLoop contínuo (`Errno 30: Read-only file system`) | Container hardening (`read_only`, `cap_drop: [ALL]`, `tmpfs`, UID `10001`) + anti-cheat `docker inspect` |
| `03` | Prometheus Scrape Target DOWN + Wrong Metrics Path | Pleno | Prometheus + Python App | `127.0.0.1:18103` / `18113` | Target `orders-app` DOWN e métrica `dojo_orders_requests_total` ausente | Observabilidade, `/api/v1/targets`, `/metrics` exposition, PromQL |
| `04` | Reverse Proxy Missing `X-Forwarded-Proto` + Broken Healthcheck | Pleno | Nginx + Python API | `127.0.0.1:18104` | `HTTP 403 insecure_transport` em `/api/secure` + container `(unhealthy)` | Headers de TLS termination (`X-Forwarded-Proto`) + healthcheck de orquestração |
| `05` | SQLite `database is locked` Under Concurrent Load | Pleno/Sênior | Python Threaded API + SQLite | `127.0.0.1:18105` | `HTTP 500 database is locked` sob rajada concorrente (12x `POST /events`) | Contenção de lock sob carga, `PRAGMA journal_mode=WAL`, `busy_timeout` |
| `06` | Broken Rollback `v2 -> v1` Causing HTTP 500 on New Enum State | Sênior | Python API + SQLite | `127.0.0.1:18106` | `HTTP 500 ValueError` ao ler pedido `#1001` (`EM_SEPARACAO`) após rollback | Compatibilidade retroativa, padrão Expand & Contract, roll-forward + feature flag kill switch |
| `07` | PostgreSQL Auth & Database Mismatch (503 Service Unavailable) | Júnior/Pleno | PostgreSQL 16 + Python API | `127.0.0.1:18107` | `/healthz` retorna `200`, mas `/readyz` e `/api/orders` falham com `HTTP 503` | Liveness vs Readiness (`/healthz` vs `/readyz`), diagnóstico `psql`/`pg_isready`, credenciais PostgreSQL |
| `08` | PostgreSQL Full Table `Seq Scan` Guardrail (`EXPLAIN ANALYZE` Tuning) | Pleno/Sênior | PostgreSQL 16 + Python API | `127.0.0.1:18108` | `HTTP 503 slow_query_guardrail` por `Seq Scan` em 30.000 linhas | Query tuning SQL, `EXPLAIN (ANALYZE, FORMAT JSON)`, índice B-Tree composto `(customer_code, created_at DESC)` |
| `09` | Nginx HTTPS Proxy `504 Gateway Timeout` + `413 Payload Too Large` | Pleno | Nginx TLS + Python API | `127.0.0.1:18109` | `HTTP 504` em `GET /api/report` (~1.4s) e `HTTP 413` em payload JSON de 4 KB | Reverse proxy TLS, budget de `proxy_read_timeout` e `client_max_body_size` |
| `10` | Broken Alert Rule Label Matcher & Alertmanager Delivery | Sênior | Prometheus + Alertmanager | `127.0.0.1:18110` / `18120` | Outage silencioso: `dojo_service_up == 0`, mas alerta não dispara nem chega ao Alertmanager | Regras PromQL, matchers de labels (`job` vs `service`), roteamento Prometheus → Alertmanager (`/api/v2/alerts`) |

---

## Pré-requisitos

- **Docker** com **Docker Compose v2+** (`docker compose version`).
- **Python 3.12+** (somente biblioteca padrão — zero instalação de pacotes via `pip`).

---

## Quickstart

### Bash (Linux / macOS / Git Bash)

```bash
# 1. Listar os 10 incidentes e progresso salvo
python dojo.py list

# 2. Subir o incidente 01 no estado quebrado e ler o ticket de alerta
python dojo.py start 01

# 3. Diagnosticar containers, logs e endpoint ao vivo
docker ps --filter "name=sre-dojo-"
docker logs --tail 30 sre-dojo-01-nginx
curl -i http://127.0.0.1:18101/api/orders

# 4. Pedir dicas progressivas se travar (níveis 1 -> 2 -> 3)
python dojo.py hint 01 --level 1

# 5. Editar os arquivos em incidents/01-nginx-502/workspace/ e recriar o stack
docker compose -p sre-dojo-01 -f incidents/01-nginx-502/workspace/compose.yaml up -d --build --force-recreate

# 6. Validar se o incidente foi realmente resolvido (exit 0 = PASS, exit 1 = FAIL)
python dojo.py verify 01

# 7. Ler post-mortem de referência (causa raiz, correção mínima e prevenção)
python dojo.py solution 01

# 8. Resetar para praticar novamente ou limpar containers/redes/volumes
python dojo.py reset 01
python dojo.py clean 01
```

### PowerShell (Windows)

```powershell
# 1. Listar os 10 incidentes e progresso salvo
python dojo.py list

# 2. Subir o incidente 01 no estado quebrado e ler o ticket de alerta
python dojo.py start 01

# 3. Diagnosticar containers, logs e endpoint ao vivo (use curl.exe no PowerShell)
docker ps --filter "name=sre-dojo-"
docker logs --tail 30 sre-dojo-01-nginx
curl.exe -i http://127.0.0.1:18101/api/orders

# 4. Pedir dicas progressivas se travar (níveis 1 -> 2 -> 3)
python dojo.py hint 01 --level 1

# 5. Editar os arquivos em incidents\01-nginx-502\workspace\ e recriar o stack
docker compose -p sre-dojo-01 -f incidents\01-nginx-502\workspace\compose.yaml up -d --build --force-recreate

# 6. Validar se o incidente foi realmente resolvido (exit 0 = PASS, exit 1 = FAIL)
python dojo.py verify 01

# 7. Ler post-mortem de referência (causa raiz, correção mínima e prevenção)
python dojo.py solution 01

# 8. Resetar para praticar novamente ou limpar containers/redes/volumes
python dojo.py reset 01
python dojo.py clean 01
```

---

## Referência de Comandos (`dojo.py`)

| Comando | Descrição |
| :--- | :--- |
| `python dojo.py list` | Lista os 10 incidentes, dificuldade, stack, portas locais e status salvo em `.state/progress.json`. |
| `python dojo.py start <id> [--fresh]` | Copia `broken/` para `workspace/` (ou reseta com `--fresh`, rodando `down -v` antes), sobe o stack e exibe o ticket de alerta. |
| `python dojo.py status` | Mostra containers `sre-dojo-*` ativos e contagem de incidentes resolvidos. |
| `python dojo.py hint <id> --level 1\|2\|3` | Dicas progressivas: nível 1 (onde olhar), nível 2 (mecanismo falhando), nível 3 (arquivo e diretiva exata). |
| `python dojo.py verify <id>` | Executa verificações reais (HTTP/HTTPS, carga concorrente, `EXPLAIN ANALYZE`, Prometheus/Alertmanager API e `docker inspect`) e grava tempo de resolução. |
| `python dojo.py solution <id>` | Exibe post-mortem de referência: causa raiz, correção exata, comandos de verificação e lição de prevenção em produção. |
| `python dojo.py reset <id>` | Restaura `incidents/<slug>/workspace/` exatamente a partir de `broken/`. |
| `python dojo.py apply-fix <id> --confirm` | **[SPOILER / SELF-TEST]** Aplica `fixed/` sobre `workspace/`, executa `down -v --remove-orphans` e recria o stack corrigido. |
| `python dojo.py clean [id]` | Derruba containers, redes e volumes (`down -v --remove-orphans`) de um incidente ou de todos (`01`..`10`). |

---

## Testes Unitários e CI Automatizado em Docker Real

### Suíte Unitária Local (Sem Docker)

25 testes unitários (biblioteca padrão `unittest`) validam integridade do catálogo, portas loopback exclusivas, imagens oficiais permitidas, ausência de `pip install`, finais de linha Unix LF, lógica in-process de contenção SQLite / rollback / `EXPLAIN JSON` / HTTPS / métricas e higiene de confidencialidade:

```bash
python -W default -m unittest discover -s tests -v
```

### Pipeline GitHub Actions (`.github/workflows/sre-dojo-ci.yml`)

1. **`unit-tests-and-hygiene`:** executa os 25 testes unitários (`-W default`, zero warnings) e valida `python dojo.py list` em Python 3.12.
2. **`live-docker-e2e` (matrix paralela em 2 shards no `ubuntu-latest`):**
   - Shard `web-and-containers`: incidentes `01 02 03 04 05`.
   - Shard `rollback-postgres-tls-alerts`: incidentes `06 07 08 09 10`.
   - Para **cada incidente**, executa o ciclo real completo: `start --fresh` → confirma que `verify` **falha** no estado quebrado → `apply-fix --confirm` → confirma que `verify` **passa** no estado corrigido → `clean`.

---

## Segurança e Isolamento

- **Bind estrito em loopback:** todas as portas expostas vinculam-se exclusivamente a `127.0.0.1` (`18101`–`18110`, `18113`, `18120`).
- **Imagens oficiais pinadas:** `nginx:1.27-alpine`, `python:3.12-alpine`, `postgres:16-alpine`, `prom/prometheus:v2.55.1`, `prom/alertmanager:v0.35.1`.
- **Projetos Docker isolados:** cada cenário usa namespace dedicado `sre-dojo-01` .. `sre-dojo-10`.
- **Anti-cheat no incidente 02:** `verify 02` inspeciona `docker inspect` para rejeitar soluções que desabilitem `read_only`, `cap_drop: [ALL]` ou executem como `root`.

---

## Licença

Distribuído sob a licença MIT. Consulte [LICENSE](LICENSE).
