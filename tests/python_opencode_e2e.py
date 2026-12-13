#!/usr/bin/env python3
"""Isolated end-to-end regression tests for Python wire/wire-mcp and OpenCode plugin.

Covers repeated historical failure classes:
  - hostname reuse on `wire init` and live socket delivery (`send` / `listen` / `discover`)
  - no socket stealing when an identity is already actively listened on
  - SIGTERM clean exit without signal deadlock + `live/` cleanup
  - orphan listener exit on parent SIGKILL (both `wire listen` and `wire-mcp` with leaked pipe)
  - `wire-mcp` exit respects replacement PID ownership in `live/<id>.json`
  - OpenCode `WireInbox` rejects child sessions (`parentID != null`), isolates spool via
    `WIRE_OPENCODE_SPOOL_DIR`, and drains messages once a root session appears
"""
from __future__ import annotations

import json
import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WIRE_BIN = str(ROOT / "python" / "wire")
WIRE_MCP_BIN = str(ROOT / "python" / "wire-mcp")
OPENCODE_PLUGIN = ROOT / "opencode" / "wire-inbox.js"


def isolated_env(tmp_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["HOME"] = str(tmp_dir / "home")
    env["WIRE_DIR"] = str(tmp_dir / "wire")
    env["WIRE_BIN"] = WIRE_BIN
    env["WIRE_OPENCODE_SPOOL_DIR"] = str(tmp_dir / "spool")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("WIRE_DAEMON", None)
    env.pop("WIRE_PARENT_PID", None)
    os.makedirs(env["HOME"], exist_ok=True)
    if extra:
        env.update(extra)
    return env


def run_wire(env: dict[str, str], *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [sys.executable, WIRE_BIN, *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"wire {args} exited {proc.returncode}\nstdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return proc


def read_json_line(stream, timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = max(0.05, deadline - time.monotonic())
        ready, _, _ = select.select([stream], [], [], remaining)
        if not ready:
            continue
        line = stream.readline()
        if not line:
            raise AssertionError("stream reached EOF before expected JSON line")
        return json.loads(line)
    raise AssertionError(f"timed out after {timeout}s waiting for JSON line")


def close_proc(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.kill()
        proc.wait(timeout=2)
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def wait_until(pred, timeout: float = 6.0, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return pred()


class PythonWireLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wire-py-e2e-")
        self.tmp = Path(self._tmp.name)
        self.env = isolated_env(self.tmp)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _init_agent(self, hostname: str) -> str:
        run_wire(self.env, "init", "--hostname", hostname)
        out = run_wire(self.env, "whoami").stdout
        # Extract id from host pointer written by init.
        name_ptr = Path(self.env["WIRE_DIR"]) / "identities" / "names" / hostname
        agent_id = name_ptr.read_text().strip()
        self.assertTrue(agent_id, f"missing id for {hostname}, whoami={out!r}")
        return agent_id

    def test_init_reuses_hostname_and_routes_socket_roundtrip(self) -> None:
        alpha_first = self._init_agent("alpha")
        alpha_second = self._init_agent("alpha")
        self.assertEqual(alpha_first, alpha_second)
        ident_files = list((Path(self.env["WIRE_DIR"]) / "identities").glob("*.json"))
        self.assertEqual(len(ident_files), 1, f"leaked extra identity files: {ident_files}")

        beta = self._init_agent("beta")
        listener = subprocess.Popen(
            [sys.executable, WIRE_BIN, "listen", "-i", alpha_first, "--json"],
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ready = read_json_line(listener.stdout)
            self.assertEqual(ready["type"], "ready")
            self.assertEqual(ready["id"], alpha_first)

            peers = json.loads(run_wire(self.env, "discover", "--json").stdout)
            self.assertEqual([p["hostname"] for p in peers], ["alpha"])

            sent = json.loads(
                run_wire(
                    self.env,
                    "send",
                    "--from",
                    beta,
                    "--to",
                    "alpha",
                    "--msg-type",
                    "ask",
                    "--message",
                    "merhaba",
                    "--json",
                ).stdout
            )
            self.assertEqual(sent["status"], "accepted")

            inbound = read_json_line(listener.stdout)
            self.assertEqual(inbound["type"], "ask")
            self.assertEqual(inbound["from"], beta)
            self.assertEqual(inbound["payload"], "merhaba")

            listener.send_signal(signal.SIGTERM)
            rc = listener.wait(timeout=4)
            self.assertIn(rc, (0, -signal.SIGTERM))
            live_json = Path(self.env["WIRE_DIR"]) / "live" / f"{alpha_first}.json"
            self.assertTrue(
                wait_until(lambda: not live_json.exists(), timeout=3.0),
                "live marker was not removed on SIGTERM",
            )
        finally:
            close_proc(listener)

    def test_send_requires_explicit_sender_and_rejects_self_delivery(self) -> None:
        alpha = self._init_agent("alpha")
        result = run_wire(self.env, "send", "--to", alpha, "--message", "wrong-sender", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--from required", result.stderr)
        result = run_wire(self.env, "send", "--from", alpha, "--to", alpha, "--message", "self", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("own Wire identity", result.stderr)

    def test_listen_refuses_to_steal_active_socket(self) -> None:
        alpha = self._init_agent("alpha")
        beta = self._init_agent("beta")
        primary = subprocess.Popen(
            [sys.executable, WIRE_BIN, "listen", "-i", alpha, "--json"],
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ready = read_json_line(primary.stdout)
            self.assertEqual(ready["type"], "ready")

            thief = run_wire(self.env, "listen", "-i", alpha, "--json", check=False)
            self.assertNotEqual(thief.returncode, 0)
            self.assertIn("soketi çalmıyorum", thief.stderr)

            run_wire(
                self.env,
                "send",
                "--from",
                beta,
                "--to",
                alpha,
                "--message",
                "still-mine",
                "--json",
            )
            inbound = read_json_line(primary.stdout)
            self.assertEqual(inbound["payload"], "still-mine")
        finally:
            if primary.poll() is None:
                primary.terminate()
                primary.wait(timeout=4)
            close_proc(primary)

    def test_listen_exits_when_parent_dies(self) -> None:
        alpha = self._init_agent("alpha")
        live_json = Path(self.env["WIRE_DIR"]) / "live" / f"{alpha}.json"
        launcher = textwrap.dedent(
            f"""
            import json, os, subprocess, sys, time
            child = subprocess.Popen(
                [sys.executable, {WIRE_BIN!r}, "listen", "-i", {alpha!r}, "--json"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            ready = child.stdout.readline().strip()
            print(json.dumps({{"child_pid": child.pid, "ready": json.loads(ready)}}), flush=True)
            time.sleep(60)
            """
        )
        parent = subprocess.Popen(
            [sys.executable, "-c", launcher],
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        child_pid = None
        try:
            info = read_json_line(parent.stdout)
            child_pid = info["child_pid"]
            self.assertTrue(live_json.exists())

            os.kill(parent.pid, signal.SIGKILL)
            parent.wait(timeout=2)

            def child_reaped_and_cleaned() -> bool:
                if live_json.exists():
                    return False
                try:
                    os.kill(child_pid, 0)
                    return False
                except ProcessLookupError:
                    return True

            self.assertTrue(
                wait_until(child_reaped_and_cleaned, timeout=5.0),
                f"orphan wire listen pid={child_pid} survived parent SIGKILL",
            )
        finally:
            close_proc(parent)
            if child_pid:
                try:
                    os.kill(child_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_wire_mcp_parent_death_watchdog_and_pid_guard(self) -> None:
        # Ensure a persistent default identity already exists so the ephemeral
        # MCP identity isn't pinned as default (which is intentionally undeletable).
        self._init_agent("primary-agent")
        # Hold the stdin pipe write end open in THIS test process so parent SIGKILL
        # does NOT send stdin EOF (the exact leaked-pipe orphan bug from commit 51cd87e).
        r_fd, w_fd = os.pipe()
        mcp_name = "wire-mcp-ephemeral-999999"
        env = isolated_env(self.tmp, {"WIRE_MCP_NAME": mcp_name, "WIRE_MCP_CHANNEL": "1"})
        launcher = textwrap.dedent(
            f"""
            import json, os, subprocess, sys, time
            child = subprocess.Popen(
                [sys.executable, {WIRE_MCP_BIN!r}],
                stdin={r_fd},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            print(json.dumps({{"child_pid": child.pid}}), flush=True)
            time.sleep(60)
            """
        )
        parent = subprocess.Popen(
            [sys.executable, "-c", launcher],
            env=env,
            pass_fds=(r_fd,),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        os.close(r_fd)
        child_pid = None
        try:
            info = read_json_line(parent.stdout)
            child_pid = info["child_pid"]
            name_ptr = Path(env["WIRE_DIR"]) / "identities" / "names" / mcp_name
            self.assertTrue(
                wait_until(lambda: name_ptr.exists(), timeout=5.0),
                "wire-mcp did not initialize ephemeral identity",
            )
            mcp_id = name_ptr.read_text().strip()
            live_json = Path(env["WIRE_DIR"]) / "live" / f"{mcp_id}.json"

            # Trigger initialize via the leaked write pipe so listener starts if eligible,
            # and verify parent SIGKILL still reaps wire-mcp via _watch_parent.
            init_req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            os.write(w_fd, (init_req + "\n").encode())

            os.kill(parent.pid, signal.SIGKILL)
            parent.wait(timeout=2)

            def mcp_exited() -> bool:
                try:
                    os.kill(child_pid, 0)
                    return False
                except ProcessLookupError:
                    return True

            self.assertTrue(
                wait_until(mcp_exited, timeout=6.0),
                f"orphan wire-mcp pid={child_pid} survived parent SIGKILL with open stdin pipe",
            )
            self.assertFalse(live_json.exists(), "orphan wire-mcp left live json behind")
            self.assertFalse(name_ptr.exists(), "orphan wire-mcp leaked ephemeral name pointer")
        finally:
            try:
                os.close(w_fd)
            except OSError:
                pass
            close_proc(parent)
            if child_pid:
                try:
                    os.kill(child_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

        # Ownership guard: if another live PID overwrote live/<id>.json, SIGTERM to
        # wire-mcp must leave the replacement PID's live file untouched.
        guard_id = self._init_agent("guard-host")
        guard_env = isolated_env(self.tmp, {"WIRE_MCP_NAME": "guard-host"})
        mcp = subprocess.Popen(
            [sys.executable, WIRE_MCP_BIN],
            env=guard_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            mcp.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n")
            mcp.stdin.flush()
            resp = read_json_line(mcp.stdout)
            self.assertEqual(resp["id"], 1)

            live_dir = Path(guard_env["WIRE_DIR"]) / "live"
            live_dir.mkdir(parents=True, exist_ok=True)
            sentinel = live_dir / f"{guard_id}.json"
            sentinel.write_text(json.dumps({"id": guard_id, "hostname": "guard-host", "pid": os.getpid()}))

            mcp.terminate()
            mcp.wait(timeout=4)
            self.assertTrue(sentinel.exists(), "exiting wire-mcp removed another PID's live json")
        finally:
            close_proc(mcp)


class OpenCodePluginTests(unittest.TestCase):
    def test_root_session_only_and_spool_override_isolation(self) -> None:
        node = shutil.which("node")
        self.assertIsNotNone(node, "node binary is required for OpenCode plugin test")
        with tempfile.TemporaryDirectory(prefix="wire-opencode-e2e-") as raw_tmp:
            tmp = Path(raw_tmp)
            env = isolated_env(tmp)
            harness = textwrap.dedent(
                f"""
                import {{ mkdirSync, writeFileSync, existsSync }} from "node:fs";
                import {{ join }} from "node:path";
                import {{ pathToFileURL }} from "node:url";

                const mod = await import(pathToFileURL({str(OPENCODE_PLUGIN)!r}).href);
                const spoolDir = join(process.env.WIRE_OPENCODE_SPOOL_DIR, String(process.pid));
                const nakataSpool = join(process.env.HOME, ".nakata", "wire-opencode", String(process.pid));
                mkdirSync(spoolDir, {{ recursive: true }});
                mkdirSync(nakataSpool, {{ recursive: true }});

                const msgFile = join(spoolDir, "001.json");
                const legacyFile = join(nakataSpool, "legacy.json");
                writeFileSync(msgFile, JSON.stringify({{ text: "ping-root" }}));
                writeFileSync(legacyFile, JSON.stringify({{ text: "should-not-read-legacy" }}));

                const delivered = [];
                const toasts = [];
                const client = {{
                  session: {{
                    list: async () => ({{ data: [] }}),
                    get: async ({{ path: {{ id }} }}) => ({{
                      data: id === "child-1" ? {{ id, parentID: "root-1" }} : {{ id, parentID: null }},
                    }}),
                    promptAsync: async (req) => {{
                      delivered.push(req);
                      return {{ data: {{ ok: true }} }};
                    }},
                  }},
                  tui: {{
                    showToast: async (t) => toasts.push(t),
                  }},
                }};

                const plugin = await mod.WireInbox({{ client }});
                await plugin.event({{ event: {{ type: "session.created", properties: {{ info: {{ id: "child-1" }} }} }} }});
                await new Promise((r) => setTimeout(r, 50));
                if (delivered.length !== 0) {{
                  throw new Error("child session illegally adopted spool message: " + JSON.stringify(delivered));
                }}
                if (!existsSync(msgFile)) {{
                  throw new Error("msgFile disappeared on child session event");
                }}

                await plugin.event({{ event: {{ type: "session.created", properties: {{ info: {{ id: "root-1" }} }} }} }});
                await new Promise((r) => setTimeout(r, 80));
                console.log(JSON.stringify({{
                  delivered,
                  msgRemaining: existsSync(msgFile),
                  legacyRemaining: existsSync(legacyFile),
                  toastCount: toasts.length,
                }}));
                """
            )
            proc = subprocess.run(
                [node, "--input-type=module", "-e", harness],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"opencode harness failed\nstdout: {proc.stdout}\nstderr: {proc.stderr}",
            )
            result = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertEqual(len(result["delivered"]), 1)
            self.assertEqual(result["delivered"][0]["path"]["id"], "root-1")
            self.assertEqual(result["delivered"][0]["body"]["parts"], [{"type": "text", "text": "ping-root"}])
            self.assertFalse(result["msgRemaining"], "delivered spool file should be removed")
            self.assertTrue(
                result["legacyRemaining"],
                "WIRE_OPENCODE_SPOOL_DIR override must never drain ~/.nakata fallback",
            )


if __name__ == "__main__":
    unittest.main()
