# Project Pioneer v2 — Autonomous Security, Edge Gate & Sandbox Platform

VPS-portable, zero-vendor-lock-in web security and deployment platform with:
- **Control Plane & AES-256-GCM Secret Vault** (`services/control-plane`) — persistent SQLite (`node:sqlite`), ZIP project ingest/export, encrypted per-project secret store, and SSE run streaming.
- **Autonomous Security Agent & Real AST Engine** (`services/agent-orchestrator`) — parses JS/JSX/TS/TSX via `@babel/parser` + `@babel/traverse` + `@babel/generator`, HTML5 via `parse5`, and CSS via `postcss`; generates real unified diffs (`diff`), extracts secrets to vault, parameterizes SQL concatenation/templates, neutralizes DOM XSS sinks, restricts `fetch` credentials, strips bypassable `.age-gate` overlays, and runs a live Stage 03 HTTP verification suite before marking any deployment `LIVE`.
- **Resource-Capped Sandbox Playground Runner** (`services/sandbox-runner`) — enforces selectable `2–4 GB RAM` & `2–4 vCPU` caps locally (and scales to `8–32 GB RAM` / `6–16 vCPU` when connected to a VPS) with hardened Docker flags (`--network=none` for static phase, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--user 10001:10001`, `--pids-limit=64`), plus an isolated Node worker fallback when Docker/WSL2 is unavailable on Windows.
- **Edge Gate & Layer-7 WAF** (`services/edge-gate`) — cryptographic HMAC-SHA256/JWT cookie enforcement returning `HTTP 403` with `0` protected origin bytes prior to verification, Layer-7 WAF scrubbing (SQLi, XSS, path traversal, CMDi, scanner UAs), and sliding-window IP rate limiting.

## Local Quickstart (Windows / macOS / Linux)
```bash
npm install
npm start
```
Open `http://127.0.0.1:3000`.

Run all syntax checks and automated tests:
```bash
npm run lint:syntax
npm test
```

## One-Command Linux VPS Deployment (Ubuntu / Debian)
```bash
git clone <repo-url> pioneer && cd pioneer
bash scripts/vps-setup.sh pioneer.yourdomain.com
```
Or manually with Docker Compose:
```bash
cp .env.example .env
docker build -f services/sandbox-runner/worker.Dockerfile -t pioneer-sandbox-worker:latest .
docker compose up -d --build
```

## Scaling RAM & CPU When Connected to a VPS
By default, the Sandbox Playground caps runs to `2–4 GB RAM` and `2–4 vCPU`.
To unlock higher VPS limits (`8–32 GB` RAM / `6–16` vCPU):
1. Set `VPS_CONNECTED=true`, `VPS_MAX_RAM_GB=32`, and `VPS_MAX_CPUS=16` in `.env`, **or**
2. Click **Configure** under **VPS Resource Scaling** in the Studio left rail and save your VPS host/limits.
