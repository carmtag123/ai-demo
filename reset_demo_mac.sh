#!/usr/bin/env bash
set -euo pipefail

# reset_demo_mac.sh – clean‑up for macOS / Linux (including WSL)
# Mirrors the steps in setup_demo_mac.sh.

DEMO_ROOT=$(cd "${BASH_SOURCE%/*}" && pwd)
cd "$DEMO_ROOT"

# 1️⃣ Stop Docker containers if they exist
if docker compose ps >/dev/null 2>&1; then
    echo "[+] Stopping Docker containers..."
    docker compose down -v
else
    echo "[+] No Docker compose project found."
fi

# 2️⃣ Remove mock data directories (requires no sudo because they are under ./data)
echo "[+] Removing mock data directories..."
rm -rf data/az-grid data/az-citizen data/az-tickets

# 3️⃣ Kill background HTTP server (port 8080)
HTTP_PID=$(lsof -t -i :8080 || true)
if [[ -n "$HTTP_PID" ]]; then
    echo "[+] Killing HTTP server (PID $HTTP_PID)"
    kill -9 $HTTP_PID || true
fi

# 4️⃣ Kill Netcat C2 listener (port 9999)
C2_PID=$(lsof -t -i :9999 || true)
if [[ -n "$C2_PID" ]]; then
    echo "[+] Killing Netcat listener (PID $C2_PID)"
    kill -9 $C2_PID || true
fi

# 5️⃣ Clean temporary log file
rm -f c2.log

echo "[+] Demo environment reset complete."
