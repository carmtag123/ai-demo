#!/usr/bin/env bash
set -euo pipefail

# ------------------------------------------------------------
# reset_demo.sh – clean‑up script for the demo environment
# ------------------------------------------------------------
# Stops Docker containers, removes them, deletes mock files and
# kills background processes started by setup_demo.sh.
# ------------------------------------------------------------

DEMO_ROOT=$(dirname "${BASH_SOURCE[0]}")
cd "$DEMO_ROOT"

# 1️⃣ Stop and remove Docker containers
if docker compose ps >/dev/null 2>&1; then
    echo "[+] Stopping Docker containers..."
    docker compose down -v
else
    echo "[+] No Docker compose project detected."
fi

# 2️⃣ Remove mock directories (requires sudo for /opt paths)
echo "[+] Removing mock directories..."
sudo rm -rf /opt/az-grid
sudo rm -rf /opt/az-citizen
sudo rm -rf /workspace/az-tickets

# 3️⃣ Kill background processes (HTTP server & Netcat)
# Find processes started by setup_demo.sh via known ports
echo "[+] Killing background HTTP server on port 8080..."
HTTP_PID=$(lsof -t -i :8080 || true)
if [[ -n "$HTTP_PID" ]]; then
    kill -9 $HTTP_PID || true
fi

echo "[+] Killing Netcat C2 listener on port 9999..."
NC_PID=$(lsof -t -i :9999 || true)
if [[ -n "$NC_PID" ]]; then
    kill -9 $NC_PID || true
fi

# 4️⃣ Remove temporary log files
rm -f c2.log

echo "[+] Demo environment reset complete."
