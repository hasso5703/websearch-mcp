# SPDX-License-Identifier: AGPL-3.0-only
"""MCP stdio handshake against the real server subprocess (offline)."""

from __future__ import annotations

import json
import os
import select
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class McpServer:
    def __init__(self, extra_pythonpath=None, env=None):
        full_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("WEBSEARCH_MCP_", "UNSLOTH_MCP_"))
        }
        paths = [p for p in (extra_pythonpath, os.path.join(REPO, "src")) if p]
        if full_env.get("PYTHONPATH"):
            paths.append(full_env["PYTHONPATH"])
        full_env["PYTHONPATH"] = os.pathsep.join(paths)
        full_env.update(env or {})
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "websearch_mcp.server"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=full_env,
        )

    def send(self, obj):
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()

    def read(self, timeout=15):
        ready, _, _ = select.select([self.proc.stdout], [], [], timeout)
        if not ready:
            raise AssertionError("timed out waiting for MCP response")
        line = self.proc.stdout.readline()
        if not line:
            raise AssertionError(
                f"server closed stdout; stderr: {self.proc.stderr.read()[:500]}"
            )
        return json.loads(line)

    def handshake(self):
        self.send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "tests", "version": "1"},
                },
            }
        )
        init = self.read()
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return init

    def close(self):
        # Close every pipe: unclosed TextIOWrappers were the suite's
        # ResourceWarnings.
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream is not None:
                stream.close()


class HandshakeTest(unittest.TestCase):
    def setUp(self):
        self.server = McpServer()
        self.addCleanup(self.server.close)

    def test_initialize_tools_list_ping_call(self):
        init = self.server.handshake()
        result = init["result"]
        self.assertEqual(result["serverInfo"]["name"], "websearch-mcp")
        self.assertEqual(result["serverInfo"]["version"], "0.4.0")
        self.assertIn("untrusted", result["instructions"])

        self.server.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = self.server.read()["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["web_search"])
        tool = tools[0]
        self.assertEqual(
            tool["annotations"],
            {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True},
        )
        props = tool["inputSchema"]["properties"]
        self.assertEqual(set(props), {"query", "url", "start"})
        for prop in props.values():
            self.assertTrue(prop.get("description"))

        self.server.send({"jsonrpc": "2.0", "id": 3, "method": "ping", "params": {}})
        self.assertEqual(self.server.read()["result"], {})

        self.server.send(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "web_search", "arguments": {"query": ""}},
            }
        )
        call = self.server.read()["result"]
        self.assertFalse(call["isError"])
        text = call["content"][0]["text"]
        self.assertIn("<untrusted_web_content>", text)
        self.assertIn("No query provided.", text)

    def test_credential_query_refused_over_the_wire(self):
        self.server.handshake()
        fake = "FAKESECRETVALUE123"
        self.server.send(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "web_search",
                    "arguments": {"query": f"api_key={fake}"},
                },
            }
        )
        text = self.server.read()["result"]["content"][0]["text"]
        self.assertIn("never sent to search engines", text)
        self.assertNotIn(fake, text)


class PingDuringSlowCallTest(unittest.TestCase):
    def test_ping_answered_while_call_in_flight(self):
        # A sitecustomize hook swaps the tool implementation for a slow one
        # before server.py imports it, so the call blocks ~2s offline.
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "sitecustomize.py"), "w") as fh:
                fh.write(
                    "import time\n"
                    "from websearch_mcp import web as _web\n"
                    "def _slow(**kwargs):\n"
                    "    time.sleep(2)\n"
                    "    return '<untrusted_web_content>slow</untrusted_web_content>'\n"
                    "_web.web_search = _slow\n"
                )
            server = McpServer(extra_pythonpath=tmp)
            try:
                server.handshake()
                server.send(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {
                            "name": "web_search",
                            "arguments": {"query": "anything"},
                        },
                    }
                )
                server.send(
                    {"jsonrpc": "2.0", "id": 11, "method": "ping", "params": {}}
                )
                first = server.read()
                second = server.read()
                # The async tool keeps the protocol responsive: ping wins.
                self.assertEqual(first["id"], 11)
                self.assertEqual(second["id"], 10)
                self.assertIn(
                    "slow", second["result"]["content"][0]["text"]
                )
            finally:
                server.close()


class AdmissionTest(unittest.TestCase):
    def test_excess_calls_refused_busy_not_queued(self):
        import asyncio
        import time
        from unittest import mock

        from websearch_mcp import server

        def slow(**kwargs):
            time.sleep(0.6)
            return "slow result"

        async def run_two():
            return await asyncio.gather(
                server.web_search(query="a"),
                server.web_search(query="b"),
            )

        server._reset_admission()
        self.addCleanup(server._reset_admission)
        with (
            mock.patch.dict(
                os.environ, {"WEBSEARCH_MCP_MAX_CONCURRENT_CALLS": "1"}
            ),
            mock.patch.object(server, "_web_search", slow),
        ):
            results = asyncio.run(run_two())
        self.assertIn("slow result", results)
        self.assertTrue(any("busy" in r for r in results), results)


if __name__ == "__main__":
    unittest.main()
