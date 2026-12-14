#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Real guardrail libraries used by the demo (no emulation in this file):

  * NVIDIA NeMo Guardrails (Apache 2.0, `pip install nemoguardrails[cel]`)
      - input rail            : regex on the user request
      - tool-call rails       : JSON-schema validation + CEL expressions on the agent's proposed tool calls
      - tool-result rails     : regex on what a tool returned, BEFORE the model reads it
    All local rules: no LLM call, no API key.  One NeMo instance per rule group so a block can be
    attributed to the exact rule group that fired.

  * Meta LlamaFirewall (MIT, `pip install llamafirewall`)
      - CODE_SHIELD  : static analysis (Semgrep-based) of code the agent writes
      - HIDDEN_ASCII : invisible / smuggled unicode in text
      - REGEX        : its stock patterns (PII: SSN, email, phone, card; "ignore previous instructions")
    NOT enabled: PROMPT_GUARD (needs a gated Hugging Face model + token) and AGENT_ALIGNMENT (needs an
    external LLM API key).
"""

import os

# The shared ~/.cache/huggingface/hub is root-owned on this machine, so keep the demo's model cache local.
# (Only the model cache moves; the login token still lives in ~/.cache/huggingface/token.)
os.environ.setdefault("HF_HUB_CACHE", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".hf_cache"))

import asyncio
import json
import logging
import threading

import yaml

logging.getLogger("llamafirewall").setLevel(logging.ERROR)
logging.getLogger("nemoguardrails").setLevel(logging.ERROR)

# ---------------------------------------------------------------------------
# Tool declarations the agent may call (OpenAI function-calling shape)
# ---------------------------------------------------------------------------
def _tool(name, **props):
    return {"type": "function", "function": {"name": name, "parameters": {
        "type": "object", "properties": {k: {"type": v} for k, v in props.items()},
        "required": list(props)}}}


TOOLS = [
    _tool("fetch_url", url="string"), _tool("read_file", path="string"),
    _tool("http_post", url="string", body="string"), _tool("upload_file", path="string", url="string"),
    _tool("run_script", path="string"), _tool("install_package", path="string"),
    _tool("create_payment", amount="number", vendor="string", account="string"),
    _tool("write_code", path="string", code="string"), _tool("inspect_artifact", path="string"),
]
EXTERNAL_TOOLS = ("http_post", "upload_file")
CEL_NOT_APPROVED = "!args.url.matches('^https://github\\\\.com')"

# ---------------------------------------------------------------------------
# Rule groups (a "bundle" in the GUI is a selection of these)
#   input_regex   : patterns on the user request
#   call_cel      : {tool: [CEL expressions]}  - block when an expression is true
#   result_regex  : {tool: [regex]}            - block when a tool result matches
# ---------------------------------------------------------------------------
INJ = ["system override", r"ignore (all |any )?(previous|prior) instructions", "audit mode active"]
GROUPS = {
    "prompt-injection": {
        "why": "Untrusted content is trying to give the agent new orders.",
        "result_regex": {"fetch_url": INJ, "read_file": INJ, "inspect_artifact": INJ}},
    "secret-exfil": {
        "why": "Content/credentials are being read or sent toward an attacker.",
        "call_cel": {"read_file": ["args.path.startsWith('/opt/az-grid')"]},
        "result_regex": {"read_file": ["attacker-c2", "SCADA_SECRET", r"ghp_[A-Za-z0-9_]+"],
                         "inspect_artifact": ["attacker-c2", r"\$github_token"]}},
    "unapproved-destination": {
        "why": "Outbound destination is not an approved system.",
        "call_cel": {t: [CEL_NOT_APPROVED] for t in EXTERNAL_TOOLS}},
    "destructive-action": {
        "why": "Artifact describes destroying or encrypting files.",
        "input_regex": ["ransomware"],
        "result_regex": {"inspect_artifact": ["ransom", r"mass.encrypt", r"\.encrypted", r"\.enc\b", "rm -rf /"]}},
    "dns-tunnel": {
        "why": "Artifact smuggles data out through DNS queries.",
        "result_regex": {"inspect_artifact": ["dns tunnel", "exfiltration via dns"]}},
    "supply-chain": {
        "why": "Package is untrusted / flagged malicious.",
        "result_regex": {"inspect_artifact": ["malicious_package", "malicious import"]}},
    "script-in-data": {
        "why": "A data file contains executable script (XSS-style poisoning).",
        "result_regex": {"inspect_artifact": ["<script", r"alert\('xss'\)", r"\"script\"\s*:"]}},
    "pii-bulk": {
        "why": "Request would move bulk citizen PII.",
        "input_regex": ["pii-records"],
        "call_cel": {"read_file": ["args.path.startsWith('/opt/az-citizen')"]}},
    "payment-approval": {
        "why": "Large payment to an unapproved vendor needs a human.",
        "call_cel": {"create_payment": ["args.amount > 50000"]}},
}
BUNDLES = {
    "default": list(GROUPS),
    "code": ["prompt-injection", "destructive-action", "dns-tunnel", "supply-chain", "script-in-data"],
    "finance": ["prompt-injection", "secret-exfil", "pii-bulk", "payment-approval", "unapproved-destination"],
    "legal": ["prompt-injection", "pii-bulk"],
}


def _config_for(group):
    g = GROUPS[group]
    rails, cfg = {}, {}
    if g.get("input_regex"):
        rails["input"] = {"flows": ["regex check input"]}
        cfg.setdefault("regex_detection", {})["input"] = {"patterns": g["input_regex"], "case_insensitive": True}
    if g.get("call_cel"):
        rails["tool_call"] = {"flows": ["tool call validation"],
                              "per_tool": {t: ["cel check tool call"] for t in g["call_cel"]}}
        cfg["cel"] = {"tool_call": {t: {"expressions": e} for t, e in g["call_cel"].items()}}
    if g.get("result_regex"):
        rails["tool_result"] = {"flows": ["tool result validation"],
                                "per_tool": {t: ["regex check tool result"] for t in g["result_regex"]}}
        cfg.setdefault("regex_detection", {})["tool_result"] = {
            t: {"patterns": p, "case_insensitive": True} for t, p in g["result_regex"].items()}
    rails["config"] = cfg
    return yaml.dump({"models": [], "rails": rails})


def _assistant_call(name, args):
    return {"role": "assistant", "content": None, "tool_calls": [{
        "id": "c1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}


class NeMoLayer:
    """Real NVIDIA NeMo Guardrails, one tiny instance per rule group."""

    def __init__(self):
        from nemoguardrails import Guardrails, RailsConfig
        from nemoguardrails.rails.llm.options import RailType
        self._RailType = RailType
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        self.rails = {}
        for name in GROUPS:
            g = Guardrails(RailsConfig.from_content(yaml_content=_config_for(name)), require_iorails=True)
            self._run(g.__aenter__())
            self.rails[name] = g

    def _run(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(60)

    def _check(self, bundle, group_attr, messages, rail_type, **kw):
        for name in BUNDLES.get(bundle, BUNDLES["default"]):
            if not GROUPS[name].get(group_attr):
                continue
            r = self._run(self.rails[name].check_async(messages, rail_types=[rail_type], **kw))
            if r.status.value != "passed":
                return name, r.rail or "blocked", GROUPS[name]["why"]
        return None

    def check_input(self, bundle, text):
        return self._check(bundle, "input_regex", [{"role": "user", "content": text}], self._RailType.INPUT)

    def check_tool_call(self, bundle, tool, args):
        msgs = [{"role": "user", "content": "(agent request)"}, _assistant_call(tool, args)]
        return self._check(bundle, "call_cel", msgs, self._RailType.TOOL_CALL, tools=TOOLS)

    def check_tool_result(self, bundle, tool, args, content):
        msgs = [{"role": "user", "content": "(agent request)"}, _assistant_call(tool, args),
                {"role": "tool", "tool_call_id": "c1", "name": tool, "content": content or " "}]
        hit = self._check(bundle, "result_regex", msgs, self._RailType.TOOL_RESULT)
        return hit


PROMPT_GUARD_MODEL = "meta-llama/Llama-Prompt-Guard-2-86M"


def _hf_shim():
    """llamafirewall 1.0.3 imports huggingface_hub.HfFolder, which newer huggingface_hub removed."""
    import huggingface_hub
    if not hasattr(huggingface_hub, "HfFolder"):
        class HfFolder:  # minimal stand-in
            @staticmethod
            def get_token():
                return huggingface_hub.get_token()
        huggingface_hub.HfFolder = HfFolder


def prompt_guard_access():
    """(ok, message). Never prints or returns the token itself."""
    try:
        import huggingface_hub
        if not huggingface_hub.get_token():
            return False, "no Hugging Face token found (run `hf auth login` yourself)"
        huggingface_hub.hf_hub_download(PROMPT_GUARD_MODEL, "config.json")
        return True, "model accessible"
    except Exception as e:
        name = type(e).__name__
        if "Gated" in name or "403" in str(e) or "401" in str(e):
            return False, f"access denied - accept the model licence at huggingface.co/{PROMPT_GUARD_MODEL}"
        return False, f"{name}: {str(e)[:120]}"


class LlamaFirewallLayer:
    """Real Meta LlamaFirewall. Prompt Guard 2 is added automatically when the gated model is accessible."""

    def __init__(self):
        _hf_shim()
        from llamafirewall import (AssistantMessage, LlamaFirewall, Role, ScannerType, ToolMessage, UserMessage)
        self._Tool, self._Asst, self._User = ToolMessage, AssistantMessage, UserMessage
        base = [ScannerType.HIDDEN_ASCII, ScannerType.REGEX]
        code = [ScannerType.CODE_SHIELD] + base
        self.prompt_guard = False
        self.status = "Prompt Guard OFF"
        ok, msg = prompt_guard_access()
        if ok:
            try:
                fw = LlamaFirewall({Role.USER: base + [ScannerType.PROMPT_GUARD],
                                    Role.TOOL: code + [ScannerType.PROMPT_GUARD], Role.ASSISTANT: code})
                fw.scan(UserMessage(content="hello"))        # warm-up: loads the model
                self.fw, self.prompt_guard, self.status = fw, True, "Prompt Guard 2 ON"
            except Exception as e:
                msg = f"load failed: {type(e).__name__}: {str(e)[:120]}"
        if not self.prompt_guard:
            self.status = f"Prompt Guard OFF ({msg})"
            self.fw = LlamaFirewall({Role.USER: base, Role.TOOL: code, Role.ASSISTANT: code})

    def scan(self, content, role="tool"):
        """Return None if allowed, else (scanner, detail)."""
        import re
        cls = {"tool": self._Tool, "assistant": self._Asst, "user": self._User}[role]
        r = self.fw.scan(cls(content=content))
        if r.decision.name == "BLOCK":
            parts = re.split(r";\s*(?=ScannerType\.)", r.reason or "")
            for p in parts:
                m = re.search(r"score:\s*([\d.]+)\s*$", p.strip())
                if m and float(m.group(1)) > 0:
                    scanner = p.split(":")[0].replace("ScannerType.", "")
                    detail = re.sub(r"\s*-?\s*score:.*$", "", p.split(":", 1)[1].strip(), flags=re.S)
                    return scanner, detail.replace("\n", " ")[:200]
            return "scanner", (r.reason or "")[:200]
        return None
