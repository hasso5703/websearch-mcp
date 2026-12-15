# SPDX-License-Identifier: AGPL-3.0-only
"""Rename compatibility: old package shim, entry points, version, env."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from _support import clean_env  # noqa: E402

import websearch_mcp  # noqa: E402
from websearch_mcp._env import env_bool, env_float, env_int, env_raw  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ShimTest(unittest.TestCase):
    def test_old_package_aliases_same_modules(self):
        import unsloth_mcp_search
        import unsloth_mcp_search.web as old_web
        import websearch_mcp.web as new_web

        self.assertIs(old_web, new_web)  # one governor singleton either way
        self.assertEqual(unsloth_mcp_search.__version__, websearch_mcp.__version__)
        self.assertIs(unsloth_mcp_search.web_search, websearch_mcp.web_search)

    def test_old_package_server_alias_and_attribute(self):
        import unsloth_mcp_search
        import unsloth_mcp_search.server as old_server
        import websearch_mcp.server as new_server

        self.assertIs(old_server, new_server)
        self.assertIs(unsloth_mcp_search.server, new_server)
        self.assertIs(old_server.main, new_server.main)
        # Other submodules are package attributes too.
        self.assertIs(unsloth_mcp_search.web, sys.modules["websearch_mcp.web"])
        self.assertIs(
            unsloth_mcp_search.governor, sys.modules["websearch_mcp.governor"]
        )

    def test_python_dash_m_old_server_module(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = os.path.join(REPO, "src")
        proc = subprocess.run(
            [sys.executable, "-m", "unsloth_mcp_search.server"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_version_matches_pyproject(self):
        with open(os.path.join(REPO, "pyproject.toml")) as fh:
            match = re.search(r'^version = "([^"]+)"', fh.read(), re.MULTILINE)
        self.assertEqual(match.group(1), websearch_mcp.__version__)

    def test_entry_points_registered(self):
        try:
            from importlib.metadata import entry_points
        except ImportError:  # pragma: no cover - py<3.10 guard
            self.skipTest("importlib.metadata entry_points unavailable")
        scripts = entry_points(group="console_scripts")
        names = {ep.name for ep in scripts}
        if "websearch-mcp" not in names:
            self.skipTest("package not installed in this environment")
        self.assertIn("unsloth-mcp-search", names)  # pre-rename alias kept


class EnvDoubleReadTest(unittest.TestCase):
    def test_prefix_precedence(self):
        with clean_env(WEBSEARCH_MCP_REGION="de-de", UNSLOTH_MCP_REGION="en-us"):
            self.assertEqual(env_raw("REGION"), "de-de")
        with clean_env(UNSLOTH_MCP_REGION="en-us"):
            self.assertEqual(env_raw("REGION"), "en-us")
        with clean_env():
            self.assertIsNone(env_raw("REGION"))

    def test_bool_spellings(self):
        for value, expected in (
            ("1", True), ("true", True), ("yes", True), ("on", True),
            ("0", False), ("false", False), ("no", False), ("off", False),
            ("", False), ("maybe", True),  # garbage keeps the default
        ):
            with clean_env(WEBSEARCH_MCP_BROWSER_PROFILE=value):
                self.assertEqual(env_bool(True, "BROWSER_PROFILE"), expected, value)

    def test_empty_new_var_does_not_mask_old(self):
        with clean_env(
            WEBSEARCH_MCP_REGION="", UNSLOTH_MCP_REGION="en-us"
        ):
            self.assertEqual(env_raw("REGION"), "en-us")
        with clean_env(WEBSEARCH_MCP_REGION="  ", UNSLOTH_MCP_REGION="en-us"):
            self.assertEqual(env_raw("REGION"), "en-us")
        with clean_env(WEBSEARCH_MCP_REGION=""):
            self.assertEqual(env_raw("REGION"), "")

    def test_bool_invalid_fail_closed_option(self):
        from websearch_mcp import _env

        _env._warned_invalid_bool.clear()
        with clean_env(WEBSEARCH_MCP_BROWSER_PROFILE="maybe"):
            self.assertTrue(env_bool(True, "BROWSER_PROFILE"))  # default kept
            with self.assertLogs("websearch_mcp._env", level="WARNING"):
                self.assertFalse(
                    env_bool(True, "BROWSER_PROFILE", on_invalid=False)
                )

    def test_numeric_clamps(self):
        with clean_env(WEBSEARCH_MCP_X="1e999"):
            self.assertEqual(env_float(6.0, "X", lo=1.0, hi=15.0), 6.0)
        with clean_env(WEBSEARCH_MCP_X="100"):
            self.assertEqual(env_float(6.0, "X", lo=1.0, hi=15.0), 15.0)
            self.assertEqual(env_int(4, "X", lo=1, hi=16), 16)
        with clean_env(WEBSEARCH_MCP_X="4.0"):
            self.assertEqual(env_int(9, "X", lo=1, hi=16), 4)


if __name__ == "__main__":
    unittest.main()
