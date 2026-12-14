#!/usr/bin/env bash
# The GUI now selects the Guardrails bundle itself (pipeline.py BUNDLES: default|code|finance|legal).
# This script only matters if you run the optional NVIDIA guardrails container.
set -euo pipefail
[ $# -eq 1 ] || { echo "Usage: $0 <default|code|finance|legal>"; exit 1; }
if docker ps --format '{{.Names}}' | grep -qx guardrails; then
    docker restart guardrails
else
    echo "[Guardrails] No guardrails container running - bundle '$1' is applied inside the GUI instead."
fi
