#!/usr/bin/env bash
set -euo pipefail

# Project Pioneer — One-Command Ubuntu/Debian VPS Setup Script
# Installs Docker Engine + Docker Compose plugin, generates cryptographic keys,
# configures UFW firewall (22, 80, 443), builds the hardened sandbox worker image,
# and launches the multi-service stack behind Caddy (TLS 1.3).

DOMAIN="${1:-localhost}"

echo "[Pioneer VPS Setup] Domain: ${DOMAIN}"

if ! command -v docker >/dev/null 2>&1; then
  echo "[Pioneer VPS Setup] Installing Docker Engine & Compose plugin..."
  sudo apt-get update -y
  sudo apt-get install -y ca-certificates curl gnupg openssl ufw
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "${USER}" || true
fi

if [ ! -f .env ]; then
  cp .env.example .env
  SECRET=$(openssl rand -hex 32)
  VAULT_KEY=$(openssl rand -hex 32)
  sed -i "s|change-me-to-a-64-char-random-hex-secret-before-vps-deploy|${SECRET}|g" .env
  sed -i "s|change-me-to-a-32-byte-aes-gcm-master-key-before-vps-deploy|${VAULT_KEY}|g" .env
  sed -i "s|VPS_DOMAIN=pioneer.example.com|VPS_DOMAIN=${DOMAIN}|g" .env
  sed -i "s|VPS_CONNECTED=false|VPS_CONNECTED=true|g" .env
  echo "[Pioneer VPS Setup] Generated .env with fresh cryptographic keys and VPS_CONNECTED=true"
fi

if command -v ufw >/dev/null 2>&1; then
  sudo ufw allow 22/tcp || true
  sudo ufw allow 80/tcp || true
  sudo ufw allow 443/tcp || true
  sudo ufw --force enable || true
fi

echo "[Pioneer VPS Setup] Building hardened non-root sandbox worker image..."
docker build -f services/sandbox-runner/worker.Dockerfile -t pioneer-sandbox-worker:latest .

echo "[Pioneer VPS Setup] Launching Project Pioneer services..."
docker compose up -d --build

echo "[Pioneer VPS Setup] Stack running. Health check:"
docker compose ps
