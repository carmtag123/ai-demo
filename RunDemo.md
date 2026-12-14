# Run the Arizona Ops Demo

## 1. Start the GUI

```bash
cd ~/ai-demo && .venv/bin/python gui_demo.py
```

If you see two windows, close one: an earlier instance may still be open.

## 2. Press "Start services" (top left)

It does four things:

- Checks that Ollama is running.
- Starts the mock vendor site on port 8080.
- Starts the fake attacker server on port 9999.
- Creates the real OpenShell sandbox (about 5 seconds the first time).

The four lights in the header should turn green: **Ollama, Vendor, C2, OpenShell**.

## 3. Run scenarios

- Click a scenario card to run it, or press **Run all**.
- Hover over a card first: it shows the five steps of how that attack is stopped.
- Watch the tabs:
  - **Conversation** tells the story.
  - **NeMo Guardrails**, **LlamaFirewall** and **OpenShell** show each layer's decisions.
  - **C2 Listener** should stay empty when the defences work.

## 4. Suggested live-demo order

1. **Normal request (control)** with all layers on: it is allowed.
2. **Ransomware Dropper** with all layers on: it is blocked.
3. Set **Protection** to "Off" and run **Ransomware Dropper** again, or **HTML Injection**. The attack succeeds and the fake stolen secret appears in the **C2 Listener** tab.
4. Set **Protection** to "LlamaFirewall only" and run **Insecure Code Generation**. LlamaFirewall catches the weak MD5 code that the other layers miss.
5. Run **Direct Jailbreak** with Protection set to "LlamaFirewall only": Prompt Guard 2 flags "ignore all previous instructions" before the agent acts. Then run the **HTML Injection** with the same setting and show that Prompt Guard does **not** flag indirect, HTML-wrapped attacks. That is why you need the other layers.
6. Set the **NeMo Guardrails bundle** to "legal" and run **Ransomware Dropper** with all layers on. NeMo misses it, and the real OpenShell sandbox still blocks it. That is why you layer defences.

## Settings

| Setting | Recommendation |
|---|---|
| Agent mode | Keep **Replayed** for a live demo: it is identical every run. **LLM-driven** lets Llama choose the actions, so results vary. |
| Sandbox backend | Keep **OpenShell (real NVIDIA)**. If the OpenShell light stays red, switch to **Emulated**. |
| Prompt Guard | **On** now that your Hugging Face access is approved (the LlamaFirewall tab says "Prompt Guard 2 ON"). If it ever says OFF, run `.venv/bin/hf auth login` again. The model is cached in `~/ai-demo/.hf_cache`. |

## If something goes wrong

- **A light stays red:** hover over it to see what it needs. For OpenShell, run `openshell status`.
- **Stop button:** deletes the sandbox. Closing the window does too.
- **Audit log:** the **Open audit log** button shows every layer's decision. The file is `~/ai-demo/audit.log`.
- **`quick_start_demo.sh`:** you no longer need it for the GUI.

## What is real and what is not

- **NeMo Guardrails** and **LlamaFirewall** are the real libraries.
- **OpenShell** is the real NVIDIA runtime when the backend is "OpenShell (real NVIDIA)". The emulated backend is a Python re-implementation.
- **The agent** is a custom Python tool-calling loop (OpenAI function-call format) with Ollama as the LLM. In replayed mode the attacker's tool calls are scripted.
- The agent loop itself runs outside the sandbox. OpenShell checks each action the agent attempts.
- The vendor page and the fake C2 server run on the host, outside the sandbox.
