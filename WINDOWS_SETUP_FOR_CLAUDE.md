# Instructions for Claude Code on the Windows machine

Goal: get the Arizona Ops secure-agent demo running with the full feature set (real NeMo Guardrails, LlamaFirewall,
NVIDIA OpenShell) via WSL2 Ubuntu. Read RunDemo.md for how the demo is used.

Rules: do not read, create or ask for Hugging Face tokens or passwords. Steps needing a sudo password, Docker Desktop
install, NVIDIA's OpenShell installer, or `hf auth login` are for the user - tell them exactly what to run.

1. In PowerShell check `wsl --status`. If no Ubuntu: tell the user to run `wsl --install -d Ubuntu-24.04` (admin) and reboot.
2. Inside Ubuntu make sure systemd is on: /etc/wsl.conf must contain `[boot]` / `systemd=true`
   (then user runs `wsl --shutdown` from PowerShell).
3. Docker: `docker info` must work inside Ubuntu (Docker Desktop with WSL integration for this distro).
4. Copy this folder into the Linux filesystem (not /mnt/c), e.g. `cp -r /mnt/c/Users/<user>/<where>/ai-demo ~/ai-demo`.
5. `cd ~/ai-demo && ./install_wsl.sh` and act on its "Remaining for the human" list.
6. Launch: `.venv/bin/python gui_demo.py` (needs WSLg, Windows 11 / current `wsl --update`). Press "Start services";
   header lights Ollama, Vendor, C2, OpenShell should be green.
7. Verify: Replayed mode, protection "All layers": Normal request = ALLOWED, Ransomware Dropper = BLOCKED;
   protection "Off": Ransomware Dropper = SUCCEEDED and the C2 Listener tab shows data.
Fallback without WSL: `run_demo_windows.ps1` (native; emulated OpenShell, Code Shield may not work).
