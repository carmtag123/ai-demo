#!/usr/bin/env bash
set -euo pipefail

# Cross‑platform wrapper that detects the host OS and delegates to the
# appropriate setup script (macOS/Linux or Windows PowerShell).

DEMO_ROOT=$(cd "${BASH_SOURCE%/*}" && pwd)
cd "$DEMO_ROOT"

# Detect OS via uname. On Windows Subsystem for Linux, uname -o returns "Msys".
OS=$(uname -s)
case "$OS" in
  Darwin*)
    echo "[+] Detected macOS – running macOS setup"
    exec ./setup_demo_mac.sh
    ;;
  Linux*)
    # Assume a Linux‑like environment (including WSL). Use the Bash version.
    echo "[+] Detected Linux/WSL – running Linux setup"
    exec ./setup_demo_mac.sh
    ;;
  *)
    # Fallback: probably Windows native. Instruct to run the PowerShell script.
    echo "[!] Non‑bash environment detected ($OS). Please run 'setup_demo_win.ps1' in PowerShell."
    exit 1
    ;;
esac
