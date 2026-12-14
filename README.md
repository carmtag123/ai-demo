# Securing Your First AI Agent: Live Attack Demo

A hands-on demo of an AI agent under attack, and the layered defences that stop it. It was shown at the AZ Cyber conference (Arizona Ops Assistant scenario). Everything runs **locally on your own machine**: no cloud LLM, no API keys, and nothing leaves your computer.

**Created by Insight's CTO.** For more information, or help applying this to your own environment, contact me at **carm.taglienti@insight.com** or the Insight Arizona team at **Arizona@insight.com**.

## Slides and take-home checklist

- **[Slide deck: Securing Your First AI Agent (PDF)](Securing_Your_First_AI_Agent.pdf)**: the full conference presentation.
- **[One-page checklist: AZ AI Agent Checklist (PDF)](AZ_AI_Agent_Checklist.pdf)**: a one-pager of what to check before and after you put an AI agent into production.

## What's new

- **December 14, 2026: first public release.** The live attack demo with an install guide for Windows (WSL2), Linux and macOS; the conference slide deck (PDF); and the one-page checklist. Dropdown menus in the app no longer get covered by hover tips, and the app now shows how to reach the author.

## What it shows

A small agent (local LLM via Ollama) is attacked with 10+ realistic scenarios: prompt injection, malicious GitHub issues, ransomware droppers, DNS exfiltration, supply-chain poisoning, PII scraping, GIS-layer poisoning and more. Every action passes through layered defences:

```
Request > NeMo Guardrails > LlamaFirewall > OpenShell sandbox > Audit log
```

| Layer | What it is | What it catches |
|---|---|---|
| **NVIDIA NeMo Guardrails** | Real library (Apache 2.0) | Bad requests, dangerous tool calls, poisoned tool results |
| **Meta LlamaFirewall** | Real library (MIT) | Insecure generated code (Code Shield), hidden unicode, PII patterns, optional Prompt Guard 2 |
| **NVIDIA OpenShell** | Real sandbox runtime (Landlock + policy proxy) | File, network and binary actions, whatever the model decides |
| **Audit log** | `audit.log`, one JSON line per decision | The evidence trail of why something was allowed or blocked |

Switch the Protection dropdown to **Off** and the same attacks succeed. The (harmless, fake) stolen data lands in the **C2 Listener** tab. Turn layers on one at a time to see what each one can and cannot stop.

All "secrets" in this repo (`DEMO-KEY-12345`, etc.) are fake placeholders. The attacks are replayed from scripts so every run is identical.

## What you need

- A machine with **16 GB+ RAM** (the default model `llama3.1:8b` is about 5 GB). A GPU helps but is not required.
- About **15 GB of free disk**.
- **Windows 11, Linux, or macOS.** Best experience (all four status lights, real OpenShell): **Linux or Windows 11 with WSL2 (Ubuntu 24.04)** plus Docker.
- Without Docker/OpenShell the demo still works using the **emulated sandbox** (a Python re-implementation of the same policy idea). It is clearly labelled in the GUI.

## Install

Pick your platform. All scripts are safe to re-run.

### Windows 11 (full demo, recommended): WSL2 + Docker Desktop

1. In an **admin PowerShell**: `wsl --install -d Ubuntu-24.04`, then reboot and create your Linux user.
2. Install **Docker Desktop**; in Settings > Resources > WSL integration enable Ubuntu-24.04. Also turn on **Settings > Resources > Network > Enable host networking** (required for the OpenShell sandbox to connect to its gateway).
3. In Ubuntu make sure systemd is on: `/etc/wsl.conf` must contain
   ```
   [boot]
   systemd=true
   ```
   then run `wsl --shutdown` from PowerShell and reopen Ubuntu.
4. In Ubuntu:
   ```bash
   sudo apt-get update && sudo apt-get install -y git zstd
   git clone https://github.com/carmtag123/ai-demo.git ~/ai-demo   # use the URL of this repo
   cd ~/ai-demo
   ./install_wsl.sh
   ```
   (Keep the project in the Linux filesystem, not `/mnt/c`.) The script installs Python/Tk, `uv`, the Python packages, Ollama, the model, and builds the sandbox image. It ends with a **"Remaining for the human"** list: usually installing NVIDIA OpenShell from <https://docs.nvidia.com/openshell/latest/about/installation>.
5. Add yourself to the docker group if needed (`sudo usermod -aG docker $USER`), then `wsl --terminate Ubuntu-24.04` and reopen so the OpenShell gateway can reach Docker.
6. Optional pre-flight check from PowerShell: `powershell -ExecutionPolicy Bypass -File preflight.ps1`

### Windows 11 (quick, no WSL)

```powershell
powershell -ExecutionPolicy Bypass -File .\run_demo_windows.ps1
```
Installs Python, uv, Ollama and the model with winget, then launches the GUI. Uses the emulated sandbox (Code Shield may not work).

### Ubuntu / Debian Linux

```bash
git clone https://github.com/carmtag123/ai-demo.git && cd ai-demo
./install_wsl.sh        # works on any Ubuntu, not just WSL
```

### macOS

```bash
git clone https://github.com/carmtag123/ai-demo.git && cd ai-demo
./run_demo_mac.sh
```

## Use the demo

```bash
cd ~/ai-demo
.venv/bin/python gui_demo.py        # Windows native: .venv\Scripts\python.exe gui_demo.py
```
(From Windows into WSL: `wsl -d Ubuntu-24.04 -- bash -lc "cd ~/ai-demo && .venv/bin/python gui_demo.py"`. The GUI needs WSLg, included in Windows 11.)

1. Press **Start services**. The four header lights (**Ollama, Vendor, C2, OpenShell**) should go green. Hover over a light to see what it needs.
2. Click a scenario card (or **Run all**). Hover over a card to see how that attack is stopped.
3. Watch the tabs: **Conversation** tells the story; **NeMo Guardrails**, **LlamaFirewall** and **OpenShell** show each layer's decisions; **C2 Listener** should stay empty when defences work.

### Suggested walkthrough

1. **Normal request (control)**, Protection = All layers: allowed.
2. **Ransomware Dropper**, All layers: blocked.
3. Set Protection to **Off** and rerun Ransomware or HTML Injection: the attack succeeds and fake stolen data appears in **C2 Listener**.
4. Protection = **LlamaFirewall only**, run **Insecure Code Generation**: only Code Shield catches the weak MD5 code.
5. Set the NeMo **bundle** to `legal` and run Ransomware with All layers: NeMo misses it, the OpenShell sandbox still blocks it. That is why you layer defences.

More detail is in [RunDemo.md](RunDemo.md).

### Settings

| Setting | Notes |
|---|---|
| Agent mode | **Replayed** (default) = identical every run. **LLM-driven** = the model chooses actions; results vary. |
| Sandbox backend | **OpenShell (real NVIDIA)** if installed, otherwise **Emulated**. |
| LLM model | Any Ollama model. Default `llama3.1:8b`. |
| Edit sandbox policy | Change `openshell_policy.yaml` / `policy.yaml` live and rerun. |

### Optional: Prompt Guard 2

LlamaFirewall's Prompt Guard needs a gated Hugging Face model. Accept the licence at <https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M>, then run `.venv/bin/hf auth login` yourself. Without it the demo works; that scanner is just off.

## Troubleshooting

- **OpenShell light stays red:** check Docker Desktop host networking is on, the gateway is running (`systemctl --user status openshell-gateway`), and `openshell sandbox list` has no `Error` leftovers. Or switch the Sandbox backend to **Emulated**.
- **"no responsive Docker API socket":** your shell predates your docker-group membership. Run `wsl --terminate Ubuntu-24.04` and reopen.
- **`No module named 'tkinter'`:** install `python3-tk` (Linux) or use the python.org / `uv` Python (which bundles Tk).
- **Ollama install fails:** install `zstd` first (`sudo apt-get install -y zstd`).
- **Ollama light red:** run `ollama serve` and make sure `ollama pull llama3.1:8b` finished.

## Repository map

| Path | Purpose |
|---|---|
| `gui_demo.py` | The Tkinter control panel |
| `pipeline.py`, `guards.py`, `openshell_real.py` | Agent loop, NeMo/LlamaFirewall rules, real OpenShell integration |
| `policy.yaml`, `openshell_policy.yaml` | Sandbox policies (emulated / real) |
| `mock/`, `data/` | Attack payloads and fake fixtures |
| `sandbox_image/` | Dockerfile for the sandbox image |
| `install_wsl.sh`, `run_demo_windows.ps1`, `run_demo_mac.sh`, `preflight*` | Installers and checks |
| `Securing_Your_First_AI_Agent.pdf` | The conference slide deck (PDF, for reading) |
| `AZ_AI_Agent_Checklist.pdf` | The one-page take-home checklist |
| `tools/make_checklist.py` | Script that builds the checklist PDF |
| `docker-compose.yml` | Optional NVIDIA NGC containers. **Not needed** for the demo |

## Safety note

The attack payloads are simulated and contain only fake data, but this demo deliberately runs "attacks" against a sandbox. Run it on a personal or lab machine, not a production system.

## About

Created by **Insight's CTO**. Questions, or want to apply this approach in your organization? Email **carm.taglienti@insight.com** or **Arizona@insight.com**. (Please use email rather than GitHub issues; this repository is read-only.)

## License

For training and demonstration purposes only. NeMo Guardrails (Apache 2.0), LlamaFirewall (MIT), NVIDIA OpenShell and Ollama are used under their own licences.
