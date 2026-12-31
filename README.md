<!-- header:start -->
<h1 align="center">vuln-proof-claw</h1>
<!-- header:end -->

<p align="center"><b>A self-hosted tool for authorised web and API security testing: it checks targets against the scope you define, and links every verified finding to the stored response that supports it.</b></p>

<p align="center"><a href="README.zh-TW.md">繁體中文</a> · <a href="#quick-start">Quick start</a> · <a href="docs/README.md">Documentation</a> · <a href="CHANGELOG.md">Changelog</a></p>

<p align="center">
<a href="https://github.com/and910805/vuln-proof-claw/actions/workflows/ci.yml"><img alt="Quality" src="https://github.com/and910805/vuln-proof-claw/actions/workflows/ci.yml/badge.svg?branch=mainer"></a>
<a href="https://github.com/and910805/vuln-proof-claw/actions/workflows/container.yml"><img alt="Container security" src="https://github.com/and910805/vuln-proof-claw/actions/workflows/container.yml/badge.svg?branch=mainer"></a>
<a href="https://github.com/and910805/vuln-proof-claw/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/and910805/vuln-proof-claw"></a>
<a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

![A finished assessment in the web console: nine evidence records, evidence integrity "valid", and findings with severity, CWE and fix](docs/img/result.png)

Give it a URL you are allowed to test. It reads a bounded number of pages on that site, reports weaknesses such as missing security headers, and keeps each response in a hash chain so later changes can be detected. The web console is in English and Traditional Chinese.

> [!IMPORTANT]
> This is alpha software. Use it only on systems you own or have explicit permission to test.

## Quick start

You need Git and Docker Compose v2.

```bash
git clone https://github.com/and910805/vuln-proof-claw.git
cd vuln-proof-claw
docker compose up --build -d
curl --fail http://127.0.0.1:8080/api/v1/health/ready
```

When the last command returns JSON instead of an error, the service is ready. If it fails, wait a few seconds and run it again. In Windows PowerShell, type `curl.exe` instead of `curl`.

1. Open <http://127.0.0.1:8080/> and choose **Assess a URL**.
2. Enter the URL, confirm that you are authorised, and press **Start assessment**.
3. Read the findings, then download the report as JSON, Markdown, HTML or SARIF, or as one verifiable ZIP bundle.

Use a hostname, not an IP address. The service runs in a container, so `localhost` means that container, not your computer. API documentation is at <http://127.0.0.1:8080/docs>.

`docker compose down` stops the service and keeps the database. The Compose file is for local use: it listens only on `127.0.0.1`, has no login, uses a default database password, and allows private-network targets. Before sharing it, set `POSTGRES_PASSWORD` (before the first start, because an existing database keeps its old password), set `VULN_PROOF_CLAW_ASSESSMENT__ALLOW_PRIVATE_TARGETS=false`, and [enable authentication](docs/AUTH_AND_APPROVALS.md). Add the authentication variables to the `api` service in `compose.yaml`; the file does not pass them from `.env`.

<details>
<summary>The assessment form</summary>

![The Assess URL page: target URL, assessment mode, authorisation checkbox and assessment history](docs/img/assess.png)

</details>

## What it does

**URL assessment.** It follows same-origin links within a budget of 5, 15 or 30 pages. It checks for cleartext HTTP, missing security headers, version disclosure and weak cookie flags. If it finds an OpenAPI 3.x or Swagger 2.0 document, it lists the operations and can call up to ten GET/HEAD operations that need no parameters. An operation that declares authentication but answers without it becomes a candidate finding.

**Finding review.** Through the API, an operator can mark a finding verified, rejected or in need of manual review. A verified finding must have intact evidence from the same engagement, a stated method and the reviewer's reason. Comparison-based claims also need separate control evidence. See [Finding review](docs/FINDING_REVIEW.md).

**Long-running missions.** From the command line, a mission can recover an application's endpoints from its JavaScript, HTML or browser traffic. Given test accounts, it can then compare how those endpoints answer anonymous, ordinary and privileged users. Differences become leads for a person to check, not verified findings.

**AI clients.** A local MCP server gives Codex, Claude Code and similar clients nine tools for assessments, plans and reports. The client cannot widen the scope or approve its own actions. Set `PROOFCLAW_API_URL` to `http://127.0.0.1:8080`; see [MCP setup](docs/MCP_SETUP.md). When you run an assessment through MCP, ask for the `deep` preset: the API currently rejects the other presets the MCP server offers, including its default.

## How it works

```mermaid
flowchart LR
    A["Proposed action"] --> B{"In scope?"}
    B -- no --> X["Denied"]
    B -- yes --> C{"Risk level"}
    C -- "automatic" --> E["Bounded request"]
    C -- "needs approval" --> D["Approver decides"]
    D -- approved --> E
    E --> F["Evidence record"]
    F --> G["Finding and report"]
```

A scope lists allowed hosts, networks, ports, schemes and paths, denied hosts, networks and paths, and a time window. Deny rules win, and anything not listed is refused. The assessment client checks the resolved address, pins it for the connection, and does not follow redirects.

### Approval levels

| Level | Examples | Default |
| --- | --- | --- |
| L0 | Public pages, `robots.txt`, passive fingerprinting | Runs automatically |
| L1 | Directory enumeration, port scan, active API probe | Needs approval, unless the engagement allows L1 to run automatically |
| L2 | Vulnerability scan, exploit attempt, password test, file upload | Needs approval |
| L3 | Post-exploitation, privilege escalation, lateral movement | Needs approval |
| L4 | Changing or deleting data, persistence, destructive operations | Disabled; needs the engagement setting and an approval |

Unknown action types count as L2. Each engagement also has a maximum level. An approval expires, works once, and covers one exact action, target and set of parameters. No approval can override the scope or the few action types that are always refused, such as disabling security controls. Approving requires API authentication with separate operator and approver tokens.

This is policy, not a list of built-in attacks; see [Limits](#limits).

### Evidence chain

Each record's SHA-256 digest covers the response bytes, details of the capture, and the previous record's digest. Changing a stored byte, a field or the order breaks the check, and the API then refuses to produce a report with verified findings. The chain is not signed: someone who can write to the database could rebuild it or remove the newest records unnoticed. [Evidence chain](docs/EVIDENCE_CHAIN.md) describes the exact format.

A downloaded bundle holds reports and digests, never raw responses. With the [command line](#command-line) installed, check it offline:

```bash
vuln-proof-claw verify-bundle engagement-disclosure.zip
```

This confirms that the files match the manifest and the chain links are unbroken. It cannot recompute evidence digests without the raw responses, and it does not prove who made the bundle.

## Command line

You need Python 3.12 or newer. From the cloned folder:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --editable .
.venv/bin/vuln-proof-claw --version
.venv/bin/vuln-proof-claw doctor
```

On Windows, use `python -m venv .venv` and replace `.venv/bin/` with `.venv\Scripts\`. The other commands in this README leave this path out; add it, or activate the environment first.

`doctor` checks the configuration, the API, the database and whether Docker is installed. It exits with code 1 if anything is missing. If you use the Compose setup, expect the database check to fail, because Compose does not expose its database.

| Command | Purpose |
| --- | --- |
| `doctor` | Check the local setup |
| `verify-bundle` | Check a downloaded bundle offline |
| `preflight` | Run curl, Nmap, Nuclei, ffuf, httpx and WPScan once to see whether the right program answers |
| `mission` | Validate, create, run, pause and stop missions, and check test credentials |

Try `vuln-proof-claw mission validate examples/engagement.yaml`: it prints the scope a file would authorise, without a database or network access. Creating and running missions needs a PostgreSQL database prepared with `python -m alembic upgrade head`; the Compose database is not exposed. A new mission stays pending until `mission resume`. In `mission run`, `--recon` turns on endpoint discovery and `--identities` adds the account comparison; `--help` lists the rest. See [Running missions](docs/AUTONOMOUS_MISSIONS.md).

`mission hunt` lets a language model explore the target and then has every claim tested in a separate conversation. It sends the target's responses to a model provider and costs money, so it is a separate command with its own spending limit. See [Model-driven hunting](docs/HUNTER.md).

<details>
<summary>Common settings</summary>

Settings are environment variables. [.env.example](.env.example) lists most of them. The program does not load a `.env` file itself.

| Variable | Purpose | Default |
| --- | --- | --- |
| `VULN_PROOF_CLAW_APP__ENVIRONMENT` | `development`, `test` or `production` | `development` |
| `VULN_PROOF_CLAW_API__HOST` | API address | `127.0.0.1` |
| `VULN_PROOF_CLAW_API__PORT` | API port | `8080` |
| `VULN_PROOF_CLAW_DATABASE__URL` | PostgreSQL URL | Local PostgreSQL |
| `VULN_PROOF_CLAW_LOGGING__FORMAT` | `human` or `json` | `human` |
| `VULN_PROOF_CLAW_LOGGING__LEVEL` | Log level | `INFO` |

Never commit real keys, customer credentials or captured target data.

</details>

## Responsibility and data handling

A responsible reviewer should be able to tell who approved the work, what information may be retained and who can see the results. Record the scope and retention period before any review. Keep raw evidence in an access-controlled location, and exclude credentials, personal information and private infrastructure details from public issues.

A generated report is a starting point for human review. Distinguish observed facts, unresolved questions and confirmed impact. Follow the [security policy](SECURITY.md) for sensitive reports. Items on the [roadmap](ROADMAP.md) describe plans and may change.

## Limits

- **No scanners or exploits run yet.** The API can plan Shell, Python, Nmap, httpx, Nuclei, password and proof-of-concept actions and check them against policy, but no shipped component executes those plans. The other catalogued tools are listed only.
- **Requests come from the main process.** The isolated worker container and its Docker controls exist in the code but are not connected to assessments or missions.
- **Mission probes are recorded differently.** Endpoint discovery and account comparison are summarised in the audit log, but do not create approval actions or evidence records.
- **The browser option judges hosts by name.** Every HTTP(S) request it makes is checked against the scope and the engagement's rate limit, but not against the address the name resolves to. It refuses all WebSocket connections. See [Safe automation](docs/SAFE_AUTOMATION.md).
- **The console covers assessments and projects.** Its approval, evidence and finding pages are placeholders; use the API.
- **A valid hash is not proof of a vulnerability.** It shows only that the stored records are consistent. A person still has to judge the claim.

[ROADMAP.md](ROADMAP.md) lists plans, without promised dates.

## Development

With the virtual environment active:

```bash
python -m pip install --editable ".[dev]"
python -m ruff check .
python -m mypy
python -m pytest --cov=vuln_proof_claw --cov-report=term-missing
python scripts/check_bilingual_docs.py
```

CI also runs `pip_audit`, `bandit -r src` and the web console tests. Tests against live PostgreSQL and Docker are opt-in, and the default suite does not contact external targets. [ARCHITECTURE.md](ARCHITECTURE.md) explains the code structure, and [Web console](docs/WEB_UI.md) covers the frontend.

## Contributing

Bug reports and focused pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) first. Every English document needs a matching `.zh-TW.md` file.

Report security problems privately, as described in [SECURITY.md](SECURITY.md), not in a public issue.

## License

[MIT](LICENSE)
