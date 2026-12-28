"""Offline tests for the opt-in Python example. No project data or live requests."""
import contextlib
import io
import json
import runpy
import sys
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch
from urllib import request

example = runpy.run_path(str(Path(__file__).resolve().parents[1] / "examples/hosted-check.py"))


class ExampleTests(unittest.TestCase):
    @patch("urllib.request.build_opener")
    def test_explicit_opt_in(self, build):
        with patch.object(sys, "argv", ["hosted-check.py"]), self.assertRaises(SystemExit):
            example["main"]()
        build.assert_not_called()

    @patch("urllib.request.build_opener")
    def test_requests(self, build):
        def send(req, timeout):
            self.assertEqual(req.full_url, "https://zazaguard-mcp.joshuaugwu89.workers.dev/mcp")
            self.assertEqual(req.get_header("User-agent"), "ZazaGuard-Python-Example/" + example["VERSION"])
            self.assertIsNone(req.get_header("Authorization"))
            self.assertEqual(timeout, 10)
            msg = json.loads(req.data)
            methods.append(msg["method"])
            caps = {"ruleCount": 55, "localProject": False, "localSnapshot": False}
            if msg["method"] == "initialize":
                result = {"protocolVersion": example["PROTOCOL"], "serverInfo": {"name": "zazaguard"}}
            elif msg["method"] == "notifications/initialized":
                self.assertNotIn("id", msg)
                result = None
            else:
                self.assertEqual(msg["params"], {"name": "get_capabilities", "arguments": {}})
                result = {"content": [{"text": json.dumps(caps)}]}
            reply = io.BytesIO(json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": result}).encode())
            reply.status = 202 if result is None else 200
            reply.headers = Message()
            reply.headers["Content-Type"] = "application/json"
            return reply

        methods = []
        build.return_value.open.side_effect = send
        with patch.object(sys, "argv", ["hosted-check.py", "--hosted"]), contextlib.redirect_stdout(io.StringIO()):
            example["main"]()
        self.assertEqual(methods, ["initialize", "notifications/initialized", "tools/call"])
        handler = build.call_args.args[0]
        self.assertIsInstance(handler, request.HTTPRedirectHandler)
        self.assertIsNone(handler.redirect_request(None, None, 302, "", {}, "https://example.invalid/"))


if __name__ == "__main__":
    unittest.main()
