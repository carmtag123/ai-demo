#!/usr/bin/env bash
# Run INSIDE Ubuntu on WSL2 (or any Ubuntu), from the project folder. Safe to re-run.
# Steps that need the human (sudo password, Docker Desktop, NVIDIA OpenShell installer, HF login) are only checked and reported.
set -uo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"
say() { printf '\n==> %s\n' "$*"; }
need=()

say "System packages (asks for sudo)"
sudo apt-get update -y && sudo apt-get install -y python3-tk curl git

say "uv + Python env"
command -v uv >/dev/null || { curl -LsSf https://astral.sh/uv/install.sh | sh; export PATH="$HOME/.local/bin:$PATH"; }
[ -x .venv/bin/python ] || uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r requirements.txt || need+=("pip install failed - read the error above")

say "Ollama + model"
command -v ollama >/dev/null || curl -fsSL https://ollama.com/install.sh | sh
curl -fs localhost:11434/api/tags >/dev/null || { (nohup ollama serve >/tmp/ollama.log 2>&1 &); sleep 5; }
curl -fs localhost:11434/api/tags | grep -q 'llama3.1:8b' || ollama pull llama3.1:8b

say "Docker + sandbox image"
if docker info >/dev/null 2>&1; then
  docker image inspect az-demo-sandbox:1 >/dev/null 2>&1 || docker build -t az-demo-sandbox:1 sandbox_image
else
  need+=("Docker is not reachable from WSL: install Docker Desktop and enable WSL integration for this distro, then re-run")
fi

say "OpenShell"
if command -v openshell >/dev/null; then openshell --version; systemctl --user is-active openshell-gateway || need+=("start the gateway: systemctl --user start openshell-gateway (needs systemd=true in /etc/wsl.conf)")
else need+=("OpenShell not installed: run NVIDIA's installer from https://docs.nvidia.com/openshell/latest/about/installation yourself (needs sudo). Without it the demo falls back to the emulated sandbox")
fi

say "Prompt Guard (optional)"
.venv/bin/python -c "import huggingface_hub,sys;sys.exit(0 if huggingface_hub.get_token() else 1)" 2>/dev/null || need+=("optional: accept licence at huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M then run .venv/bin/hf auth login yourself")

say "Smoke check"
.venv/bin/python -c "import guards, pipeline; print('imports ok')" || need+=("python imports failed")

echo; if [ ${#need[@]} -eq 0 ]; then echo "All set. Run:  .venv/bin/python gui_demo.py"; else echo "Remaining for the human:"; printf ' - %s\n' "${need[@]}"; fi
