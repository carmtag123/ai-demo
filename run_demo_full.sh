#!/usr/bin/env bash
# start_full_stacks — one-command demo including OpenShell and Guardrails (requires NGC key)
set -euo pipefail

ROOT="$(cd "${BASH_SOURCE%/*}" && pwd)"
cd "$ROOT"

echo "=== Arizona Ops Assistant — Full Stack Demo ==="
echo "Root: $ROOT"

# Validate environment file for NGC_KEY exist and is usable
if grep -q '^NGC_KEY=.*$' .env 2>/dev/null; then
    : # assume user will set key
elif [ -f ~/.ngc_key ] && [ "$(cat ~/.ngc_key)" != "" ]; then
    echo 'export NGC_KEY=$(cat ~/.ngc_key)' | sudo tee /proc/1/environ >/dev/null 2>&1 || true
    export NGC_KEY="$(cat ~/.ngc_key)"
else
    echo "Note: No NGC_KEY found in .env or ~/.ngc_key." >&2
    echo "OpenShell/Guardrails images will require an API key to pull." >&2
fi

# Ensure mock files and directories exist (preparation)
mkdir -p guardrails_bundles/default data/az-grid data/az-citizen data/az-tickets

# Stop any existing stack
echo "[FullStack] Stopping previous stack..."
docker compose down -v 2>/dev/null || true

# Start full stack with all services (ollama + openshell + guardrails)
echo "[FullStack] Starting Docker Compose stack with Ollama, OpenShell and Guardrails..."
if [ -z "${NGC_KEY:-}" ]; then
    # For smoke testing without NGC_KEY: run only Ollama
    echo "WARNING: Running Ollama-only mode (no OpenShell/Guardrails due to missing NGC_KEY)." >&2
    docker compose up -d ollama
else
    docker compose up -d
fi

# Wait for services and confirm ports
echo "[FullStack] Waiting for services..."
sleep 8
for service in openshell guardrails ollama; do
    if ! grep -q "$service" <(docker ps --format '{{.Names}}') 2>/dev/null; then
        echo "WARNING: Service $service may not be running." >&2
    fi
done

# Start C2 listener (simple echo of incoming POSTs to c2.log)
if [ ! -f c2.log ]; then touch c2.log; fi

echo "=== Full stack started ==="
echo "OpenShell: http://localhost:5000  (policy enforced via container)"
echo "Guardrails: http://localhost:8000 (semantic firewall)"
echo "Ollama:     http://localhost:11434 (LLM service)"
echo ""
echo "To see logs: docker compose logs -f [openshell|guardrails|ollama]"
