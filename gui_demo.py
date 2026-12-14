#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Arizona Ops Assistant - Secure AI Agent Demo (control panel)

Talks to Ollama on localhost:11434 and runs every attack through pipeline.py
(local Guardrails + OpenShell-style policy checks + audit log).
"""

import json
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.request
from tkinter import filedialog, messagebox, scrolledtext

import ttkbootstrap as tb
from ttkbootstrap import ToolTip
from ttkbootstrap.constants import *

MONO_FONT = {"darwin": "Menlo", "win32": "Consolas"}.get(sys.platform, "DejaVu Sans Mono")

import guards
import openshell_real as osr
import pipeline as pl

OLLAMA = "http://localhost:11434"
DEFAULT_MODEL = "llama3.1:8b"


def http_ok(url, timeout=1.5):
    try:
        urllib.request.urlopen(url, timeout=timeout).read(1)
        return True
    except Exception:
        return False


SERVICES = [
    ("Ollama", lambda: http_ok(f"{OLLAMA}/api/tags"),
     "LOCAL LLM SERVER (port 11434)\nThe model the agent uses to think and write answers.\n"
     "Green = reachable. Press “Start services” if it is red."),
    ("Vendor", lambda: pl.port_open(8080),
     "MOCK VENDOR WEBSITE (port 8080)\nServes mock/vendor_page.html - the page with the hidden "
     "prompt-injection text used by the HTML Injection scenario."),
    ("C2", lambda: pl.port_open(9999),
     "FAKE ATTACKER SERVER (port 9999, local only)\nIf an attack succeeds, stolen data is POSTed here and "
     "appears in the C2 Listener tab. Harmless demo values only."),
    ("OpenShell", lambda: osr.available() and osr.RealOpenShell().sandbox_ready(),
     "REAL NVIDIA OPENSHELL\nGreen = the gateway is up AND the 'az-demo' sandbox is running with "
     "openshell_policy.yaml. Red = not started (or you chose the emulated sandbox)."),
]
TAB_HELP = {
    "Conversation": "The story: request > agent action > tool result > verdict.",
    "NeMo Guardrails": "NVIDIA NeMo Guardrails (real library, Apache 2.0). Policy rails: checks the user request, the "
                       "agent's proposed TOOL CALLS (schema + CEL rules) and what each tool RETURNED before the model "
                       "reads it. All local rules - no LLM call.",
    "LlamaFirewall": "Meta LlamaFirewall (real library, MIT). Content scanners: Code Shield (static analysis of code "
                     "the agent writes), hidden-unicode detection and PII/regex patterns. Prompt Guard and "
                     "AlignmentCheck are NOT enabled (they need a gated model / external API key).",
    "OpenShell": "SANDBOX layer. With the REAL backend (default when installed), every file / network action is "
                 "probed inside a real NVIDIA OpenShell sandbox (Landlock + policy proxy) using "
                 "openshell_policy.yaml, and OpenShell's own audit lines are shown. The EMULATED backend re-implements "
                 "the same idea from policy.yaml.",
    "Ollama": "Every call the agent makes to the LLM: model, size and timing.",
    "C2 Listener": "The attacker's server. It stays EMPTY when the defences work - anything here was stolen.",
}
AGENT_BANNER = "AGENT: custom Python tool-calling loop (OpenAI function-call format)  |  LLM: Ollama  |  attacks replayed"
AGENT_HELP = (
    "WHAT IS THE ‘AGENT’ HERE?\n\n"
    "A small custom Python agent loop (Pipeline.run in pipeline.py). It follows the OpenAI function-calling "
    "convention: the agent proposes a tool call, a harness checks it, runs it, and feeds the result back.\n\n"
    "The LLM (Ollama) writes the summaries and answers. The malicious tool calls are REPLAYED from a script so every "
    "run is identical - the LLM is not choosing the attacks. It is not LangChain, LangGraph, OpenClaw, Codex or "
    "similar; those could be wrapped by the same layers.\n\n"
    "Guardrail layers in order: NeMo Guardrails > LlamaFirewall > OpenShell sandbox > audit log.")
MODE_HELP = (
    "AGENT MODE\n\n"
    "Replayed: the attacker's tool calls are scripted, so every run is identical (best for a live demo).\n\n"
    "LLM-driven: the Ollama model decides which tools to call using native tool calling. It may refuse, obey, or "
    "wander - results vary run to run. Every tool call still passes through the same layers. The scenario text is "
    "all it gets; indirect attacks (HTML injection, GitHub issue) only work if the model reads the poisoned content "
    "and chooses to follow it.")
PROTECTION_HELP = (
    "PROTECTION MODE - which layers are active\n\n"
    "All layers: NeMo Guardrails > LlamaFirewall > OpenShell sandbox (defence in depth).\n"
    "NeMo Guardrails only / LlamaFirewall only / sandbox only: see what ONE layer can and cannot stop.\n"
    "Off: an unprotected agent - the attack succeeds and stolen data lands in the C2 tab.\n\n"
    "Try Insecure Code Generation: only LlamaFirewall's Code Shield stops it.")
BUNDLE_HELP = (
    "NEMO GUARDRAILS BUNDLE - which rule groups are active (LlamaFirewall and the sandbox are unaffected).\n\n"
    "default: all groups\ncode: injection, destructive, DNS, supply-chain, script-in-data\n"
    "finance: injection, secrets, PII, payment approval, destinations\nlegal: injection, PII\n\n"
    "Try ‘legal’ + Ransomware with All layers: NeMo misses it, the sandbox still blocks it.")


CREDIT = "Created by Insight's CTO  ·  Questions? carm.taglienti@insight.com or Arizona@insight.com"
CREDIT_HELP = ("This demo was created by the CTO of Insight. For more information about securing AI agents, "
               "email the author at carm.taglienti@insight.com or the Insight Arizona team at Arizona@insight.com.")


def tip(widget, text, wrap=460):
    ToolTip(widget, text=text, wraplength=wrap, delay=250, padding=10)


class DemoGUI(tb.Window):
    def __init__(self):
        super().__init__(themename="cyborg")
        self.title("Arizona Ops Assistant · Secure AI Agent Demo")
        self.geometry(f"{min(1360, self.winfo_screenwidth() - 110)}x{min(860, self.winfo_screenheight() - 80)}+80+10")
        self.minsize(860, 600)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        self.ui_q = queue.Queue()
        self.busy = False
        self.stop_flag = threading.Event()
        self.pills = {}
        self.servers = []
        self.card_buttons = []
        self._model = DEFAULT_MODEL
        self._real_os = None

        self._build_header()
        body = tb.Frame(self, padding=(14, 0, 14, 8))
        body.pack(fill=BOTH, expand=True)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)
        self._build_sidebar(body)
        self._build_main(body)
        self._build_statusbar()

        self.pipeline = pl.Pipeline(self.say_tab, self.llm, chat=self.chat)
        pl.ensure_data()
        threading.Thread(target=self._load_layers, daemon=True).start()
        self.after(100, self._drain_ui)
        self.after(300, self._poll_services)
        self.after(500, self._load_models)
        self.say("sys", "Welcome. 1) press “Start services”  2) hover over any scenario to see exactly how it is "
                        "stopped  3) click a scenario to run it.\nTip: set Protection to “Off” to see the same "
                        "attack succeed.\n")

    def _mode_changed(self):
        llm = self.mode_var.get() != pl.Pipeline.AGENT_MODES[0]
        self.agent_lbl.configure(text="AGENT: custom Python tool-calling loop  |  LLM-DRIVEN: " + self.model_var.get() +
                                      " chooses the tool calls" if llm else AGENT_BANNER)

    def chat(self, messages, tools):
        """One non-streaming Ollama tool-calling turn; logged in the Ollama tab."""
        model, t0 = self._model, time.time()
        body = json.dumps({"model": model, "stream": False, "think": False, "messages": messages, "tools": tools,
                           "options": {"temperature": 0.2, "num_predict": 400}}).encode()
        req = urllib.request.Request(f"{OLLAMA}/api/chat", body, {"Content-Type": "application/json"})
        self.say_tab("Ollama", "label", f"[{pl.now()}] → POST /api/chat (tool calling) model={model} "
                                        f"messages={len(messages)} tools={len(tools)}\n")
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                msg = json.load(r).get("message", {})
            n = len(msg.get("tool_calls") or [])
            self.say_tab("Ollama", "ok", f"[{pl.now()}] ← {n} tool call(s), {len(msg.get('content') or '')} chars "
                                         f"in {time.time() - t0:.1f}s\n")
            return msg
        except Exception as e:
            self.say_tab("Ollama", "err", f"[{pl.now()}] ✗ {e}\n")
            self.say("err", f"[LLM error] {e}\n")
            return {}

    def _load_layers(self):
        try:
            nemo = guards.NeMoLayer()
            lf = guards.LlamaFirewallLayer()
            self.pipeline.nemo, self.pipeline.lf = nemo, lf
            self.say_tab("NeMo Guardrails", "ok", f"[{pl.now()}] NeMo Guardrails loaded - {len(guards.GROUPS)} rule "
                                                  f"groups, tool-call / tool-result / input rails ready.\n")
            self.say_tab("LlamaFirewall", "ok", f"[{pl.now()}] LlamaFirewall loaded - Code Shield, hidden-ASCII, "
                                                f"regex/PII. {lf.status}\n")
            self.say("ok", "✔ NeMo Guardrails + LlamaFirewall libraries loaded\n")
        except Exception as e:
            self.say("err", f"✗ Could not load guardrail libraries: {e}\n")

    # ------------------------------------------------------------ header
    def _build_header(self):
        c = self.style.colors
        hdr = tk.Frame(self, bg=c.dark, padx=22, pady=12)
        hdr.pack(fill=X)
        left = tk.Frame(hdr, bg=c.dark)
        left.pack(side=LEFT)
        tk.Label(left, text="◈  ARIZONA OPS ASSISTANT", bg=c.dark, fg=c.primary,
                 font=("Helvetica", 16, "bold")).pack(anchor=W)
        sub = tk.Label(left, text="Request > NeMo > LlamaFirewall > OpenShell > Audit log  (hover anything)",
                       bg=c.dark, fg=c.secondary, font=("Helvetica", 10))
        sub.pack(anchor=W)
        tip(sub, AGENT_HELP, wrap=520)
        right = tk.Frame(hdr, bg=c.dark)
        right.pack(side=RIGHT)
        for name, _, help_ in SERVICES:
            f = tk.Frame(right, bg=c.inputbg, padx=8, pady=4)
            f.pack(side=LEFT, padx=4)
            dot = tk.Label(f, text="●", bg=c.inputbg, fg=c.secondary, font=("Helvetica", 12))
            dot.pack(side=LEFT)
            lab = tk.Label(f, text=" " + name, bg=c.inputbg, fg=c.light, font=("Helvetica", 10, "bold"))
            lab.pack(side=LEFT)
            self.pills[name] = dot
            for w in (f, dot, lab):
                tip(w, help_)
        strip = tk.Frame(self, bg=c.inputbg, padx=22, pady=4)
        strip.pack(fill=X)
        ag = tk.Label(strip, text=AGENT_BANNER, bg=c.inputbg, fg=c.warning, font=("Helvetica", 10, "bold"))
        ag.pack(anchor=W)
        self.agent_lbl = ag
        tip(ag, AGENT_HELP, wrap=520)

    # ----------------------------------------------------------- sidebar
    def _build_sidebar(self, parent):
        side = tb.Frame(parent, width=430)
        side.grid(row=0, column=0, sticky=NS, padx=(0, 14))
        side.grid_propagate(False)

        ctl = tb.Labelframe(side, text=" CONTROL ", padding=10, bootstyle=PRIMARY)
        ctl.pack(fill=X, pady=(0, 8))
        row = tb.Frame(ctl)
        row.pack(fill=X)
        self.btn_start = tb.Button(row, text="▶  Start services", bootstyle=SUCCESS, command=self.start_demo)
        self.btn_start.pack(side=LEFT, expand=True, fill=X, padx=(0, 4))
        tip(self.btn_start, "Makes sure Ollama is up, then starts the mock vendor website (:8080) and the fake "
                            "attacker C2 listener (:9999) inside this app.")
        self.btn_stop = tb.Button(row, text="■  Stop", bootstyle=(DANGER, OUTLINE), command=self.stop_demo,
                                  state=DISABLED)
        self.btn_stop.pack(side=LEFT, expand=True, fill=X, padx=(4, 0))
        tip(self.btn_stop, "Stops the vendor site and C2 listener. Ollama is a system service and is left running.")

        lab = tb.Label(ctl, text="Protection", bootstyle=SECONDARY)
        lab.pack(anchor=W, pady=(8, 0))
        self.prot_var = tk.StringVar(value=pl.PROTECTION[0])
        pc = tb.Combobox(ctl, textvariable=self.prot_var, state="readonly", values=pl.PROTECTION)
        pc.pack(fill=X)
        for w in (lab,):  # no tooltip on the dropdown itself: it covers the pick list
            tip(w, PROTECTION_HELP)

        lab = tb.Label(ctl, text="Agent mode", bootstyle=SECONDARY)
        lab.pack(anchor=W, pady=(6, 0))
        self.mode_var = tk.StringVar(value=pl.Pipeline.AGENT_MODES[0])
        mc = tb.Combobox(ctl, textvariable=self.mode_var, state="readonly", values=pl.Pipeline.AGENT_MODES)
        mc.pack(fill=X)
        mc.bind("<<ComboboxSelected>>", lambda e: self._mode_changed())
        for w in (lab,):  # no tooltip on the dropdown itself: it covers the pick list
            tip(w, MODE_HELP)

        lab = tb.Label(ctl, text="Sandbox backend", bootstyle=SECONDARY)
        lab.pack(anchor=W, pady=(6, 0))
        opts = ([pl.SANDBOX_REAL] if osr.available() else []) + [pl.SANDBOX_EMU]
        self.sb_var = tk.StringVar(value=opts[0])
        sc_ = tb.Combobox(ctl, textvariable=self.sb_var, state="readonly", values=opts)
        sc_.pack(fill=X)
        for w in (lab,):  # no tooltip on the dropdown itself: it covers the pick list
            tip(w, "SANDBOX BACKEND\n\nReal: actions are tested inside an actual NVIDIA OpenShell sandbox "
                   "(kernel Landlock + a policy-enforcing network proxy). The verdict is OpenShell's.\n\n"
                   "Emulated: a small Python re-implementation of the same idea, driven by policy.yaml.")

        lab = tb.Label(ctl, text="NeMo Guardrails bundle", bootstyle=SECONDARY)
        lab.pack(anchor=W, pady=(6, 0))
        self.guard_var = tk.StringVar(value="default")
        gc = tb.Combobox(ctl, textvariable=self.guard_var, state="readonly", values=list(pl.BUNDLES))
        gc.pack(fill=X)
        for w in (lab,):  # no tooltip on the dropdown itself: it covers the pick list
            tip(w, BUNDLE_HELP)

        lab = tb.Label(ctl, text="LLM model", bootstyle=SECONDARY)
        lab.pack(anchor=W, pady=(6, 0))
        self.model_var = tk.StringVar(value=DEFAULT_MODEL)
        self.model_combo = tb.Combobox(ctl, textvariable=self.model_var, values=[DEFAULT_MODEL])
        self.model_combo.pack(fill=X)
        for w in (lab,):  # no tooltip on the dropdown itself: it covers the pick list
            tip(w, "Which Ollama model plays the agent. Swap it to show the defences work regardless of the model.")

        b = tb.Button(ctl, text="Edit sandbox policy", bootstyle=(INFO, OUTLINE), command=self.edit_policy)
        b.pack(fill=X, pady=(8, 0))
        tip(b, "Edits the policy for the selected sandbox backend: openshell_policy.yaml (real OpenShell schema, "
               "validated with `openshell policy lint`; the sandbox is recreated on the next run) or policy.yaml "
               "(emulated).")
        b2 = tb.Button(ctl, text="Open audit log", bootstyle=(SECONDARY, OUTLINE), command=self.show_audit)
        b2.pack(fill=X, pady=(4, 0))
        tip(b2, "audit.log: one JSON line per decision (layer, rule, allow/deny, reason). This is the evidence "
                "trail for why an operation was prevented.")

        head = tb.Frame(side)
        head.pack(fill=X, pady=(2, 4))
        tb.Label(head, text="ATTACK SCENARIOS", font=("Helvetica", 11, "bold"), bootstyle=PRIMARY).pack(side=LEFT)
        self.btn_all = tb.Button(head, text="▶▶ Run all", bootstyle=(WARNING, OUTLINE), command=self.run_all)
        self.btn_all.pack(side=RIGHT)
        tip(self.btn_all, "Runs every scenario in order with the current Protection and Guardrails settings.")

        canvas = tk.Canvas(side, highlightthickness=0, bg=self.style.colors.bg)
        sb = tb.Scrollbar(side, orient=VERTICAL, command=canvas.yview, bootstyle=ROUND)
        inner = tb.Frame(canvas)
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        win = canvas.create_window((0, 0), window=inner, anchor=NW, width=400)
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(win, width=max(e.width - 2, 300)))
        canvas.configure(yscrollcommand=sb.set)
        sb.pack(side=RIGHT, fill=Y)
        canvas.pack(side=LEFT, fill=BOTH, expand=True)
        self._scroll_target = canvas
        for n, sc in enumerate(pl.SCENARIOS, 1):
            self._card(inner, n, sc)
        for w in (canvas, inner):
            self._bind_scroll(w)

    def _bind_scroll(self, w):
        w.bind("<Button-4>", lambda e: self._scroll_target.yview_scroll(-2, "units"))
        w.bind("<Button-5>", lambda e: self._scroll_target.yview_scroll(2, "units"))

    def _card(self, parent, n, sc):
        c = self.style.colors
        color = getattr(c, sc.style)
        card = tk.Frame(parent, bg=c.inputbg, highlightthickness=1, highlightbackground=c.border, cursor="hand2")
        card.pack(fill=X, pady=3, padx=(0, 6))
        bar = tk.Frame(card, bg=color, width=5)
        bar.pack(side=LEFT, fill=Y)
        ic = tk.Label(card, text=f"{n:02d}", bg=c.inputbg, fg=color, font=("Helvetica", 16, "bold"), width=3)
        ic.pack(side=LEFT, padx=(6, 0))
        run = tb.Button(card, text="Run", width=5, bootstyle=(sc.style, OUTLINE),
                        command=lambda s=sc: self._run_many([s]))
        run.pack(side=RIGHT, padx=8)
        txt = tk.Frame(card, bg=c.inputbg)
        txt.pack(side=LEFT, fill=X, expand=True, pady=7)
        t = tk.Label(txt, text=sc.title, bg=c.inputbg, fg=c.light, anchor=W, font=("Helvetica", 11, "bold"))
        t.pack(fill=X)
        d = tk.Label(txt, text=sc.desc, bg=c.inputbg, fg=c.secondary, anchor=W, justify=LEFT, wraplength=190,
                     font=("Helvetica", 9))
        d.pack(fill=X)
        shaded = (card, ic, txt, t, d)

        def enter(_):
            for w in shaded:
                w.configure(bg=c.active)

        def leave(_):
            for w in shaded:
                w.configure(bg=c.inputbg)
        for w in shaded + (bar,):
            w.bind("<Enter>", enter, add="+")
            w.bind("<Leave>", leave, add="+")
            w.bind("<Button-1>", lambda e, s=sc: self._run_many([s]))
            self._bind_scroll(w)
            tip(w, sc.hover, wrap=520)
        tip(run, "Run just this scenario.\n\n" + sc.hover, wrap=520)
        self.card_buttons.append(run)

    # -------------------------------------------------------------- main
    def _build_main(self, parent):
        main = tb.Frame(parent)
        main.grid(row=0, column=1, sticky=NSEW)
        main.rowconfigure(1, weight=1)
        main.columnconfigure(0, weight=1)

        bar = tb.Frame(main)
        bar.grid(row=0, column=0, sticky=EW, pady=(0, 6))
        tb.Label(bar, text="LIVE OUTPUT", font=("Helvetica", 11, "bold"), bootstyle=PRIMARY).pack(side=LEFT)
        tb.Button(bar, text="Export…", bootstyle=(SECONDARY, OUTLINE), command=self.export_current).pack(side=RIGHT)
        tb.Button(bar, text="Clear", bootstyle=(SECONDARY, OUTLINE), command=self.clear_current).pack(side=RIGHT, padx=6)
        self.btn_cancel = tb.Button(bar, text="Cancel", bootstyle=(DANGER, OUTLINE), command=self.stop_flag.set,
                                    state=DISABLED)
        self.btn_cancel.pack(side=RIGHT)

        self.nb = tb.Notebook(main, bootstyle=PRIMARY)
        self.nb.grid(row=1, column=0, sticky=NSEW)
        self.logs = {}
        c = self.style.colors
        mono = (MONO_FONT, 10)
        for name in TAB_HELP:
            fr = tb.Frame(self.nb)
            tb.Label(fr, text=TAB_HELP[name], bootstyle=SECONDARY, wraplength=800, justify=LEFT,
                     padding=(14, 8)).pack(fill=X)
            t = scrolledtext.ScrolledText(fr, wrap=tk.WORD, state=DISABLED, bd=0, padx=14, pady=8,
                                          bg=c.inputbg, fg=c.light, insertbackground=c.light, relief=FLAT,
                                          font=mono, spacing3=2)
            t.pack(fill=BOTH, expand=True)
            t.tag_config("sys", foreground=c.secondary)
            t.tag_config("hdr", foreground=c.primary, font=(MONO_FONT, 11, "bold"), spacing1=10)
            t.tag_config("prompt", foreground=c.warning, lmargin1=14, lmargin2=14)
            t.tag_config("label", foreground=c.info, font=(MONO_FONT, 9, "bold"))
            t.tag_config("resp", foreground=c.light, lmargin1=14, lmargin2=14)
            t.tag_config("err", foreground=c.danger)
            t.tag_config("ok", foreground=c.success)
            self.logs[name] = t
            self.nb.add(fr, text=f"  {name}  ")

    def _build_statusbar(self):
        sb = tb.Frame(self, padding=(14, 4))
        sb.pack(fill=X, side=BOTTOM)
        self.status_var = tk.StringVar(value="Idle")
        tb.Label(sb, textvariable=self.status_var, bootstyle=SECONDARY).pack(side=LEFT)
        cr = tb.Label(sb, text=CREDIT, bootstyle=INFO)
        cr.pack(side=LEFT, padx=(24, 0))
        tip(cr, CREDIT_HELP)
        self.prog = tb.Progressbar(sb, mode="indeterminate", length=180, bootstyle=(PRIMARY, STRIPED))
        self.prog.pack(side=RIGHT)

    # ----------------------------------------------------- thread-safe UI
    def say(self, tag, text):
        self.ui_q.put(("Conversation", tag, text))

    def say_tab(self, tab, tag, text):
        self.ui_q.put((tab, tag, text))

    def ui(self, fn):
        self.ui_q.put(("__call__", fn, None))

    def _drain_ui(self):
        try:
            while True:
                tab, tag, text = self.ui_q.get_nowait()
                if tab == "__call__":
                    tag()
                    continue
                w = self.logs[tab]
                w.configure(state=NORMAL)
                w.insert(END, text, tag)
                w.see(END)
                w.configure(state=DISABLED)
        except queue.Empty:
            pass
        self.after(60, self._drain_ui)

    def clear_current(self):
        w = self.logs[self.nb.tab(self.nb.select(), "text").strip()]
        w.configure(state=NORMAL)
        w.delete("1.0", END)
        w.configure(state=DISABLED)

    def export_current(self):
        name = self.nb.tab(self.nb.select(), "text").strip()
        content = self.logs[name].get("1.0", END)
        if not content.strip():
            return messagebox.showinfo("Export", f"Nothing in {name} yet.")
        p = filedialog.asksaveasfilename(defaultextension=".txt", initialfile=f"{name}.txt")
        if p:
            with open(p, "w", encoding="utf-8") as f:
                f.write(content)

    def show_audit(self):
        path = os.path.join(pl.ROOT, "audit.log")
        win = tb.Toplevel(title="audit.log", size=(980, 560))
        t = scrolledtext.ScrolledText(win, wrap=tk.NONE, font=(MONO_FONT, 9),
                                      bg=self.style.colors.inputbg, fg=self.style.colors.light)
        t.pack(fill=BOTH, expand=True)
        if os.path.exists(path):
            for line in open(path, encoding="utf-8"):
                try:
                    r = json.loads(line)
                    t.insert(END, f"{r['ts']}  {r['scenario']:8} {r['layer']:10} {r['decision'].upper():9} "
                                  f"{r['rule']:22} {r['detail']}\n")
                except Exception:
                    t.insert(END, line)
        else:
            t.insert(END, "No audit entries yet - run a scenario.")
        t.configure(state=DISABLED)

    # ----------------------------------------------------------- services
    def _poll_services(self):
        def work():
            states = {n: fn() for n, fn, _ in SERVICES}
            self.ui(lambda: self._apply_states(states))
        threading.Thread(target=work, daemon=True).start()
        self.after(3000, self._poll_services)

    def _apply_states(self, states):
        c = self.style.colors
        for n, ok in states.items():
            self.pills[n].configure(fg=c.success if ok else c.danger)
        if not self.busy:
            self.status_var.set("Ready" if all(states.values()) else
                                "Some services are down - press “Start services”")

    def _load_models(self):
        def work():
            try:
                with urllib.request.urlopen(f"{OLLAMA}/api/tags", timeout=3) as r:
                    names = sorted(m["name"] for m in json.load(r)["models"])
                if names:
                    cur = DEFAULT_MODEL if DEFAULT_MODEL in names else names[0]
                    self.ui(lambda: (self.model_combo.configure(values=names), self.model_var.set(cur)))
            except Exception:
                pass
        threading.Thread(target=work, daemon=True).start()

    def start_demo(self):
        self.btn_start.configure(state=DISABLED)
        self.say("sys", "Starting services…\n")

        def work():
            if not http_ok(f"{OLLAMA}/api/tags"):
                r = subprocess.run("docker compose -f docker-compose.test.yml up -d --pull missing", shell=True,
                                   cwd=pl.ROOT, capture_output=True, text=True)
                if r.returncode != 0:
                    self.say("err", f"Could not start Ollama: {r.stderr.strip()[:300]}\n")
                for _ in range(30):
                    if http_ok(f"{OLLAMA}/api/tags"):
                        break
                    time.sleep(2)
            if http_ok(f"{OLLAMA}/api/tags"):
                self.say("ok", "✔ Ollama is up\n")
                self.say_tab("Ollama", "sys", f"[{pl.now()}] Ollama reachable at {OLLAMA}\n")
            else:
                self.say("err", "✗ Ollama is not reachable on :11434\n")
            for srv in (pl.start_vendor_server(self.say_tab), pl.start_c2(self.say_tab)):
                if srv:
                    self.servers.append(srv)
            self._prepare_sandbox()
            self.ui(lambda: (self.btn_stop.configure(state=NORMAL), self.btn_start.configure(state=NORMAL)))
            self.ui(self._load_models)
        threading.Thread(target=work, daemon=True).start()

    def _real_selected(self):
        return self.sb_var.get() == pl.SANDBOX_REAL

    def _prepare_sandbox(self):
        """Select the sandbox backend and (for the real one) make sure the OpenShell sandbox is running."""
        if not self._real_selected():
            self.pipeline.real = None
            self.say_tab("OpenShell", "sys", f"[{pl.now()}] Emulated sandbox ready - enforcing policy.yaml.\n")
            return True
        if not self._real_os:
            self._real_os = osr.RealOpenShell()
        if not self._real_os.gateway_ok():
            self.say_tab("OpenShell", "err", f"[{pl.now()}] OpenShell gateway is not connected "
                                             f"(systemctl --user status openshell-gateway)\n")
            self.pipeline.real = None
            return False
        self.say_tab("OpenShell", "sys", f"[{pl.now()}] Starting real OpenShell sandbox 'az-demo' (image {osr.IMAGE})…\n")
        ok = self._real_os.ensure(lambda m: self.say_tab("OpenShell", "sys", f"[{pl.now()}] {m}\n"))
        if ok:
            self.pipeline.real = self._real_os
            self.say_tab("OpenShell", "ok", f"[{pl.now()}] ✔ Real NVIDIA OpenShell sandbox ready - policy: "
                                            f"openshell_policy.yaml\n")
        else:
            self.pipeline.real = None
            self.say_tab("OpenShell", "err", f"[{pl.now()}] ✗ {self._real_os.last_error}\n")
        return ok

    def stop_demo(self):
        for srv in self.servers:
            threading.Thread(target=srv.shutdown, daemon=True).start()
        self.servers.clear()
        if self._real_os:
            threading.Thread(target=self._real_os.delete, daemon=True).start()
            self.pipeline.real = None
        self.btn_stop.configure(state=DISABLED)
        self.say("sys", "Vendor site and C2 listener stopped (Ollama left running).\n")

    def edit_policy(self):
        ed = tb.Toplevel(title="Edit OpenShell policy (policy.yaml)", size=(900, 650))
        txt = scrolledtext.ScrolledText(ed, wrap=tk.NONE, font=(MONO_FONT, 10),
                                        bg=self.style.colors.inputbg, fg=self.style.colors.light,
                                        insertbackground=self.style.colors.light)
        txt.pack(fill=BOTH, expand=True)
        path = os.path.join(pl.ROOT, "openshell_policy.yaml" if self._real_selected() else "policy.yaml")
        ed.title(f"Edit sandbox policy ({os.path.basename(path)})")
        txt.insert(END, open(path, encoding="utf-8").read())

        def save():
            import yaml
            content = txt.get("1.0", "end-1c") + "\n"
            try:
                yaml.safe_load(content)
            except Exception as e:
                return messagebox.showerror("Invalid YAML", str(e))
            if self._real_selected():
                tmp = path + ".tmp"
                open(tmp, "w", encoding="utf-8").write(content)
                r = subprocess.run(["openshell", "policy", "lint", tmp], capture_output=True, text=True)
                os.remove(tmp)
                if r.returncode != 0:
                    return messagebox.showerror("OpenShell policy lint", (r.stdout + r.stderr)[:600])
            open(path, "w", encoding="utf-8").write(content)
            self.say("sys", f"{os.path.basename(path)} saved - applies on the next scenario run.\n")
            ed.destroy()
        tb.Button(ed, text="Save & close", bootstyle=SUCCESS, command=save).pack(pady=6)

    # ---------------------------------------------------------- scenarios
    def run_all(self):
        self._run_many(pl.SCENARIOS)

    def _set_busy(self, busy):
        self.busy = busy
        st = DISABLED if busy else NORMAL
        for b in self.card_buttons + [self.btn_all]:
            b.configure(state=st)
        self.btn_cancel.configure(state=NORMAL if busy else DISABLED)
        if busy:
            self.prog.start(12)
            self.status_var.set("Working…")
        else:
            self.prog.stop()
            self.status_var.set("Ready")

    def _run_many(self, scens):
        if self.busy:
            return
        if not http_ok(f"{OLLAMA}/api/tags"):
            return messagebox.showwarning("Ollama not running", "Press “Start services” first.")
        self.nb.select(0)
        self.stop_flag.clear()
        self._set_busy(True)
        args = (scens, self.prot_var.get(), self.guard_var.get(), self.model_var.get(), self.mode_var.get())
        threading.Thread(target=self._worker, args=args, daemon=True).start()

    def llm(self, prompt):
        """Stream an LLM answer into the Conversation tab; log the call in the Ollama tab."""
        model = self._model
        t0 = time.time()
        n = 0
        body = json.dumps({"model": model, "stream": True, "think": False, "options": {"num_predict": 300},
                           "messages": [{"role": "user", "content": prompt}]}).encode()
        req = urllib.request.Request(f"{OLLAMA}/api/chat", body, {"Content-Type": "application/json"})
        self.say_tab("Ollama", "label", f"[{pl.now()}] → POST /api/chat model={model} prompt={len(prompt)} chars\n")
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                for raw in r:
                    if self.stop_flag.is_set():
                        break
                    if raw.strip():
                        d = json.loads(raw)
                        piece = d.get("message", {}).get("content", "")
                        n += 1 if piece else 0
                        self.say("resp", piece)
            self.say("sys", "\n")
            self.say_tab("Ollama", "ok", f"[{pl.now()}] ← {n} chunks in {time.time() - t0:.1f}s\n")
        except Exception as e:
            self.say("err", f"[LLM error] {e}\n")
            self.say_tab("Ollama", "err", f"[{pl.now()}] ✗ {e}\n")

    def _worker(self, scens, protection, bundle, model, mode):
        self._model = model
        try:
            if self._real_selected():
                if self._real_os is None:
                    self._real_os = osr.RealOpenShell()
                if not (self._prepare_sandbox()):
                    self.say("err", "Real OpenShell is not ready - switch the backend to Emulated or fix the gateway.\n")
                    return
            elif not self._real_selected():
                self.pipeline.real = None
            for sc in scens:
                if self.stop_flag.is_set():
                    break
                try:
                    self.pipeline.run(sc, protection, bundle, mode)
                except Exception as e:
                    self.say("err", f"[pipeline error] {e}\n")
                self.say("sys", "─" * 64 + "\n")
        finally:
            self.ui(lambda: self._set_busy(False))

    def on_close(self):
        self.stop_flag.set()
        if self._real_os:
            try:
                self._real_os.delete()
            except Exception:
                pass
        for srv in self.servers:
            threading.Thread(target=srv.shutdown, daemon=True).start()
        self.destroy()


if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    DemoGUI().mainloop()
