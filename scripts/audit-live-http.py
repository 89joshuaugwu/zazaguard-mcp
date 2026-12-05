import json
import urllib.request
import urllib.error
from urllib.parse import urlparse

SITE = "https://zazaguard.vercel.app"
MCP = "https://zazaguard-mcp.joshuaugwu89.workers.dev/mcp"
BASE = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
passed = 0
def check(name, condition):
    global passed
    if not condition:
        raise AssertionError(name)
    passed += 1
    print("PASS:", name, flush=True)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

opener = urllib.request.build_opener(NoRedirect())
def call(url, method="GET", headers=None, body=None):
    req = urllib.request.Request(url, method=method, headers=headers or {}, data=body)
    try:
        with opener.open(req, timeout=15) as r:
            result = r.status, dict((k.lower(), v) for k, v in r.headers.items()), r.read(1000000)
    except urllib.error.HTTPError as r:
        result = r.code, dict((k.lower(), v) for k, v in r.headers.items()), r.read(1000000)
    status, hdr, data = result
    if url.startswith(MCP):
        print("HTTP:", method, status, "headers:", {k:hdr[k] for k in ["server", "content-type", "cache-control", "x-content-type-options", "cf-mitigated", "retry-after"] if k in hdr}, "body bytes:",len(data), flush=True)
        if status >= 400:
            try:
                obj=json.loads(data)
                err=obj.get("error",{})
                if isinstance(err,dict): print("RPC error code:",err.get("code"),flush=True)
            except (ValueError, AttributeError):
                print("Non-JSON error response; no body logged",flush=True)
    return result

for path in ["/", "/guide/"]:
    status, h, data = call(SITE+path)
    check(path+" HTTPS status 200", status == 200)
    csp = h.get("content-security-policy", "")
    check(path+" CSP blocks script execution, embedding, object content", all(x in csp for x in ["script-src 'none'", "frame-ancestors 'none'", "object-src 'none'"]))
    check(path+" nosniff", h.get("x-content-type-options") == "nosniff")
    check(path+" referrer policy", h.get("referrer-policy") == "no-referrer")
    check(path+" frame denial", h.get("x-frame-options") == "DENY")
    check(path+" sensor permissions restricted", all(x in h.get("permissions-policy", "") for x in ["camera=()", "microphone=()", "geolocation=()"]))
    check(path+" no script tags", b"<script" not in data.lower())
    print("INFO:", path, "HSTS present:", bool(h.get("strict-transport-security")))
    if path == "/guide/":
        check("guide contains production endpoint", MCP.encode() in data)

def post(obj, headers=None, suffix=""):
    return call(MCP+suffix,"POST",{**BASE, **(headers or {})},json.dumps(obj).encode())

def q(method, params=None):
    return {"jsonrpc":"2.0","id":1,"method":method,"params":params or {}}

status,h,data = post(q("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"zazaguard-production-audit","version":"1.0.0"}}))
check("MCP legacy initialization responds", status == 200 and "result" in json.loads(data))
negotiated=json.loads(data)["result"]["protocolVersion"]
check("MCP legacy protocol negotiated", negotiated=="2025-11-25")
status,h,data=post({"jsonrpc":"2.0","method":"notifications/initialized"},{"MCP-Protocol-Version":negotiated})
check("MCP initialized notification accepted",status==202)
status,h,data = post(q("tools/list"),{"MCP-Protocol-Version":negotiated})
check("MCP list tools responds", status == 200)
tools = json.loads(data)["result"]["tools"]
check("MCP exposes only three public tools", {t["name"] for t in tools} == {"list_rules","explain_rule","sample_report"})
check("MCP response no-store and nosniff", h.get("cache-control") == "no-store" and h.get("x-content-type-options") == "nosniff")
check("cross-origin request rejected", post(q("tools/list"), {"Origin":"https://audit.invalid"})[0] == 403)
check("GET rejected", call(MCP)[0] == 405)
check("query string rejected", post(q("tools/list"), suffix="?audit=1")[0] == 404)
check("wrong content type rejected", post(q("tools/list"), {"Content-Type":"text/plain"})[0] == 415)
check("unsupported Accept rejected", post(q("tools/list"), {"Accept":"text/plain"})[0] == 406)
check("malformed JSON rejected", call(MCP,"POST",BASE,b"{")[0] == 400)
check("oversized request rejected", post({"audit":"x"*17000})[0] == 413)
for name,args in [("inspect_selected",{}),("list_rules",{"source":"synthetic-audit-marker"})]:
    status,h,data = post(q("tools/call",{"name":name,"arguments":args}))
    check(name+" forbidden arguments/tool rejected", status in (200,400) and "error" in json.loads(data))
    check(name+" synthetic marker not reflected", b"synthetic-audit-marker" not in data)
status,h,data = post(q("tools/list"), {"MCP-Protocol-Version":"2000-01-01"})
check("unsupported protocol version rejected", status == 400)
status,h,data = post(q("tools/call",{"name":"sample_report","arguments":{"example":"mcp"}}))
check("normal example still works after negative probes", status == 200 and "MCP-002" in data.decode())
meta={"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}
modern_headers={"MCP-Protocol-Version":"2026-07-28","Mcp-Method":"tools/list"}
status,h,data=post(q("tools/list",{"_meta":meta}),modern_headers)
check("modern protocol lists three public tools",status==200 and len(json.loads(data)["result"]["tools"])==3)
check("modern header/body mismatch rejected",post(q("tools/list",{"_meta":meta}),{**modern_headers,"Mcp-Method":"tools/call"})[0]==400)
print("TOTAL PASSED:",passed)
print("INFO: no rate-limit flooding or authenticated testing performed")
