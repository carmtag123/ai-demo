#!/usr/bin/env bash
set -euo pipefail

# Simple Netcat listener for the attacker C2 server.
# Usage: ./c2_listener.sh   (listens on port 9999 and prints any data received)

PORT=9999
echo "[*] Starting C2 listener on port $PORT"
nc -lvkp $PORT
