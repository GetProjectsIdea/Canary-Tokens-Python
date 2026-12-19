# Canary Tokens in Python

A **100% local, defensive-only** Python honeytoken (canary token) toolkit for exposing intruders and rogue AI coding agents before they reach real secrets.

Generate synthetic decoy credentials (`aws_credentials.decoy`, `.env.decoy`), decoy documents (Markdown, HTML tracking pixel, CSV inventory), and HMAC-signed callback URLs. Run a local callback server and web dashboard that captures every trigger, appends events to a **tamper-evident SHA-256 hash-chained JSONL audit log**, and dispatches alerts to console, JSONL files, or a local webhook.

> **Defensive use only.** Everything runs on `127.0.0.1` with synthetic credentials. No cloud accounts, external APIs, or live credentials are required.

## Features

- **Token & Decoy Generator:** Cryptographically random token IDs (`secrets`), synthetic AWS-style keys, decoy `.env` files, Markdown/HTML/CSV decoy documents, and optional HMAC-SHA256 signed HTTP callback URLs.
- **Local Callback Server & Mock AWS STS Trap:** Pure-stdlib `ThreadingHTTPServer` recording timestamp, token ID, decoy type, source IP, HTTP method, path, headers, user-agent, and severity—plus a local `/mock/aws/sts` trap for synthetic AWS canary keys.
- **Tamper-Evident SHA-256 Audit Log:** Append-only JSONL log where each entry links to the previous entry's SHA-256 hash. Built-in verification detects modified fields, deleted entries, reordered lines, or injected records.
- **Pluggable Alert Engine:** Console output, JSONL alert log, in-memory sink, and local HTTP webhook sink.
- **Self-Contained Local Web Dashboard:** Live dark-mode dashboard at `http://127.0.0.1:8765/` backed by `/api/health`, `/api/tokens`, `/api/events`, and `/api/verify`.
- **Deterministic Lab Simulator:** Replays four local scenarios—rogue AI agent reading a decoy `.env`, intruder opening a decoy HTML document, unauthorized fake AWS key lookup, and a clean baseline workflow that produces **zero false alerts**.

## Quick Start

```bash
git clone https://github.com/GetProjectsIdea/Canary-Tokens-Python.git
cd Canary-Tokens-Python
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 1. Run the Deterministic Lab Simulator

```bash
canary-tokens simulate
```

### 2. Generate Decoys & Start the Local Callback Server

```bash
canary-tokens generate --type all --out-dir .canary-lab/decoys --registry .canary-lab/registry.json
canary-tokens serve --host 127.0.0.1 --port 8765 --registry .canary-lab/registry.json --audit-log .canary-lab/audit.jsonl
```

Open `http://127.0.0.1:8765/` in your browser to inspect registered canary tokens, live triggers, and SHA-256 audit chain integrity.

### 3. Verify the Hash-Chained Audit Log

```bash
canary-tokens verify-log .canary-lab/audit.jsonl
```

## Running Tests & Linting

```bash
ruff check src tests
pytest -vv
```

## Architecture

![Canary Tokens Architecture](docs/screenshots/architecture.webp)

## CLI Simulation Output

![Canary Tokens Simulation Output](docs/screenshots/demo-terminal.webp)

## Test Suite

![Pytest Passing](docs/screenshots/pytest-passed.webp)

## License

MIT License — see [LICENSE](LICENSE).
