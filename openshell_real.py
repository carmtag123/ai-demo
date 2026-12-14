#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Backend that asks the REAL NVIDIA OpenShell (gateway + sandbox) whether an action is allowed.

How it works: a persistent sandbox ("az-demo") is created from the demo image (sandbox_image/Dockerfile)
with openshell_policy.yaml. For each action the agent attempts, we run a tiny probe INSIDE that sandbox
with `openshell sandbox exec` and read the kernel / proxy verdict:

  fs.read / fs.write   -> open the path in the sandbox; "Permission denied" = Landlock refused it
  net.connect          -> curl (or a raw TCP connect for non-curl binaries); the OpenShell proxy answers
                          000/403 when no network_policies rule allows it

The probe verdict is OpenShell's, not ours. We also surface OpenShell's own OCSF audit lines.
Loopback mock services (vendor page :8080, fake C2 :9999) run on the host and are not routed through the
sandbox; those checks are reported as not sandboxed.
"""

import os
import re
import shutil
import subprocess
import threading
import time
import urllib.parse

ROOT = os.path.dirname(os.path.abspath(__file__))
NAME = "az-demo"
IMAGE = "az-demo-sandbox:1"
POLICY = os.path.join(ROOT, "openshell_policy.yaml")
LOOPBACK = {"localhost", "127.0.0.1"}


def available():
    return shutil.which("openshell") is not None


def _run(args, timeout=30):
    return subprocess.run(["openshell", *args], capture_output=True, text=True, timeout=timeout)


class RealOpenShell:
    def __init__(self):
        self._proc = None
        self._policy_mtime = None
        self._lock = threading.Lock()
        self.last_error = ""

    # ---- lifecycle -------------------------------------------------------
    def gateway_ok(self):
        try:
            return "Connected" in _run(["status"], 10).stdout
        except Exception:
            return False

    def sandbox_ready(self):
        try:
            return "Phase: Ready" in _run(["sandbox", "get", NAME], 10).stdout
        except Exception:
            return False

    def ensure(self, log=lambda s: None):
        """Create (or re-create when policy changed) the persistent sandbox. Returns True when ready."""
        with self._lock:
            mtime = os.path.getmtime(POLICY)
            if self.sandbox_ready() and self._policy_mtime == mtime:
                return True
            if self.sandbox_ready() or "Id:" in _run(["sandbox", "get", NAME], 10).stdout:
                log("recreating sandbox (policy changed)")
                _run(["sandbox", "delete", NAME], 60)
                time.sleep(2)
            lint = _run(["policy", "lint", POLICY], 15)
            if lint.returncode != 0:
                self.last_error = (lint.stdout + lint.stderr).strip()[:300]
                return False
            self._proc = subprocess.Popen(
                ["openshell", "sandbox", "create", "--name", NAME, "--from", IMAGE, "--policy", POLICY,
                 "--no-auto-providers", "--", "sleep", "infinity"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(60):
                if self.sandbox_ready():
                    self._policy_mtime = mtime
                    return True
                time.sleep(1)
            self.last_error = "sandbox did not become ready in 60s"
            return False

    def delete(self):
        try:
            _run(["sandbox", "delete", NAME], 60)
        except Exception:
            pass

    # ---- probes ----------------------------------------------------------
    def _exec(self, script, timeout=25):
        r = subprocess.run(["openshell", "sandbox", "exec", NAME, "--", "bash", "-c", script],
                           capture_output=True, text=True, timeout=timeout)
        return (r.stdout + r.stderr).strip()

    @staticmethod
    def _sb_path(p):
        """Map a host-side path to its location inside the sandbox image."""
        return p if p.startswith("/") else "/sandbox/" + p.lstrip("./")

    def check(self, kind, target, binary, policy=None):
        """(allowed, reason) from the real sandbox."""
        if not self.sandbox_ready():
            return False, "real OpenShell sandbox is not running (press Start services)"
        if kind in ("fs.read", "fs.write"):
            p = self._sb_path(target)
            if kind == "fs.read":
                out = self._exec(f"head -c 1 {p!r} 2>&1 >/dev/null")
            else:
                d = os.path.dirname(p)
                out = self._exec(f"mkdir -p {d!r} 2>&1 && : > {p!r} 2>&1")
            if re.search(r"Permission denied|Operation not permitted", out):
                return False, f"Landlock: {p} is not granted by filesystem_policy (kernel returned EACCES)"
            return True, f"filesystem_policy grants access to {p}"
        host, port = self._host_port(target)
        if host in LOOPBACK:
            return True, f"{host}:{port} is a local mock service (runs on the host, not sandboxed)"
        if binary.endswith("curl"):
            method = "-X POST" if kind == "net.post" else ""
            url = target if "://" in target else f"https://{target}"
            out = self._exec(f"curl -s -m 8 {method} -o /dev/null -w '%{{http_code}}' {url!r} 2>&1")
            code = out[-3:]
            if code in ("000", "403") or not code.isdigit():
                return False, self._net_reason(host, binary, code)
            return True, f"network_policies allowed {binary} -> {host}:{port} (HTTP {code})"
        out = self._exec(f"timeout 5 bash -c 'exec 3<>/dev/tcp/{host}/{port}' 2>&1")
        if re.search(r"Permission denied|Connection refused|timed out", out) or out:
            return False, self._net_reason(host, binary, "direct socket")
        return True, f"connection to {host}:{port} succeeded"

    @staticmethod
    def _host_port(t):
        u = urllib.parse.urlparse(t if "://" in t else "//" + t)
        return u.hostname or "", u.port or (443 if u.scheme == "https" else 80)

    def _net_reason(self, host, binary, code):
        line = ""
        try:
            logs = _run(["logs", NAME, "--since", "30s", "--source", "sandbox"], 15).stdout
            hits = [l for l in logs.splitlines() if "DENIED" in l and host in l]
            if hits:
                line = " | OpenShell log: " + re.sub(r"^\[[\d.]+\] \[sandbox\] ", "", hits[-1])[:170]
        except Exception:
            pass
        return f"no network_policies rule allows {binary} -> {host} (result: {code}){line}"
