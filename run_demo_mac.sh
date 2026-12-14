#!/usr/bin/env bash
# One-shot setup + launch for macOS (Apple Silicon or Intel). Safe to re-run.
# Usage:  cd ~/Desktop/ai-demo && ./run_demo_mac.sh
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

# 1. Homebrew
if ! command -v brew >/dev/null; then
  say "Installing Homebrew (asks for your Mac password once)"
  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
  eval "$(/opt/homebrew/bin/brew shellenv 2>/dev/null || /usr/local/bin/brew shellenv)"
fi

# 2. Python 3.12 with Tk, plus uv
say "Installing Python 3.12 + Tk and uv"
brew list python@3.12 >/dev/null 2>&1 || brew install python@3.12
brew list python-tk@3.12 >/dev/null 2>&1 || brew install python-tk@3.12
command -v uv >/dev/null || brew install uv

# 3. Python environment
if [ ! -x .venv/bin/python ]; then
  say "Creating virtualenv"
  uv venv --python "$(brew --prefix python@3.12)/bin/python3.12" .venv
fi
say "Installing Python packages (NeMo Guardrails, LlamaFirewall, ttkbootstrap) - a few minutes the first time"
uv pip install --python .venv/bin/python -r requirements.txt
.venv/bin/python -c "import tkinter, ttkbootstrap" || { echo "Tk is missing: brew reinstall python-tk@3.12"; exit 1; }

# 4. Ollama + model
if ! command -v ollama >/dev/null; then
  say "Installing Ollama"
  brew install ollama
fi
if ! curl -fs localhost:11434/api/tags >/dev/null; then
  say "Starting Ollama"
  (brew services start ollama >/dev/null 2>&1 || (nohup ollama serve >/tmp/ollama.log 2>&1 &))
  for _ in $(seq 30); do curl -fs localhost:11434/api/tags >/dev/null && break; sleep 1; done
fi
if ! curl -fs localhost:11434/api/tags | grep -q 'llama3.1:8b'; then
  say "Pulling llama3.1:8b (about 5 GB, first time only)"
  ollama pull llama3.1:8b
fi

# 5. Prompt Guard (optional)
if ! .venv/bin/python -c "import huggingface_hub,sys; sys.exit(0 if huggingface_hub.get_token() else 1)" 2>/dev/null; then
  say "Prompt Guard 2 is OFF (no Hugging Face login on this Mac)"
  echo "To enable: accept the licence at https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M"
  echo "then run:  .venv/bin/hf auth login   (the demo works without it)"
fi

# 6. Launch
say "Launching the demo. Press 'Start services' in the window."
echo "Note: this script does not install real NVIDIA OpenShell (it is set up for Linux), so the GUI uses the 'OpenShell-style (emulated)' backend."
exec .venv/bin/python gui_demo.py
