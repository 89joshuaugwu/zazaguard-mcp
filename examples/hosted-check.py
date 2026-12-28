"""Opt-in, read-only ZazaGuard MCP check. Python 3.10+, standard library only."""
import json
import sys
from urllib import error, request

ENDPOINT = "https://zazaguard-mcp.joshuaugwu89.workers.dev/mcp"
PROTOCOL = "2025-11-25"
VERSION = "0.3.1"
LIMIT = 65536


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def rpc(opener, method, params, number=None):
    message = {"jsonrpc": "2.0", "method": method, "params": params}
    if number is not None:
        message["id"] = number
    # Identify this application on every request. Do not claim a browser identity.
    headers = {
        "User-Agent": f"ZazaGuard-Python-Example/{VERSION}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": PROTOCOL,
    }
    req = request.Request(ENDPOINT, json.dumps(message).encode(), headers)
    with opener.open(req, timeout=10) as response:
        if number is None and response.status == 202:
            return None
        if response.status != 200 or response.headers.get_content_type() != "application/json":
            raise ValueError()
        data = response.read(LIMIT + 1)
        if len(data) > LIMIT or number is None:
            raise ValueError()
        reply = json.loads(data)
        if reply["jsonrpc"] != "2.0" or reply["id"] != number or "error" in reply:
            raise ValueError()
        return reply["result"]


def main():
    if sys.argv[1:] != ["--hosted"]:
        sys.exit("Pass --hosted to send protocol metadata to the official ZazaGuard MCP.")
    opener = request.build_opener(NoRedirect())
    init = rpc(opener, "initialize", {
        "protocolVersion": PROTOCOL,
        "capabilities": {},
        "clientInfo": {"name": "ZazaGuard-Python-Example", "version": VERSION},
    }, 1)
    if init["protocolVersion"] != PROTOCOL or init["serverInfo"]["name"] != "zazaguard":
        raise ValueError()
    rpc(opener, "notifications/initialized", {})
    result = rpc(opener, "tools/call", {"name": "get_capabilities", "arguments": {}}, 2)
    if result.get("isError"):
        raise ValueError()
    caps = json.loads(result["content"][0]["text"])
    if caps["localProject"] is not False or caps["localSnapshot"] is not False or "localReviews" in caps:
        raise ValueError()
    if type(caps["ruleCount"]) is not int or not 0 < caps["ruleCount"] < 100000:
        raise ValueError()
    print("Hosted capabilities received. Rule count", caps["ruleCount"])


if __name__ == "__main__":
    try:
        main()
    except error.HTTPError as exc:
        with exc:
            body = exc.read(LIMIT)
        if exc.code == 403 and b"Error 1010" in body:
            sys.exit("Cloudflare 1010. Check the application identifier and contact the operator.")
        sys.exit(f"Hosted check failed (HTTP {exc.code}).")
    except (OSError, ValueError, AttributeError, KeyError, TypeError, IndexError, RecursionError):
        sys.exit("Hosted check failed. Check connectivity and the MCP protocol.")
