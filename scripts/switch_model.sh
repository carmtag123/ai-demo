#!/usr/bin/env bash
# switch_model.sh - make sure a model exists in the local Ollama (host service or container)
set -euo pipefail
[ $# -eq 1 ] || { echo "Usage: $0 <model>   e.g. llama3.1:8b"; exit 1; }
MODEL="$1"
if command -v ollama >/dev/null 2>&1 && curl -fs http://localhost:11434/api/tags >/dev/null; then
    OLLAMA=(ollama)
elif docker ps --format '{{.Names}}' | grep -qx ollama; then
    OLLAMA=(docker exec ollama ollama)
else
    echo "[SwitchModel] No Ollama reachable on :11434"; exit 1
fi
if "${OLLAMA[@]}" list | awk 'NR>1{print $1}' | grep -qx "$MODEL"; then
    echo "[SwitchModel] $MODEL already installed."
else
    "${OLLAMA[@]}" pull "$MODEL"
fi
