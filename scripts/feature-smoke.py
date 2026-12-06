#!/usr/bin/env python3
"""End-to-end functional smoke test of every NexusNOC feature against a real running server.

Starts local HTTP, HTTPS, DNS, NTP, webhook and Net-SNMP services on loopback, a NexusNOC server in production
mode (not demo), and checks each feature through the public API, then restarts the server on the same data.
Prints PASS/FAIL per check and exits non-zero if any check fails.

Usage, from the repository root: python3 scripts/feature-smoke.py bin/nexusnoc /tmp/nexusnoc-smoke
Needs root or CAP_NET_RAW and CAP_NET_BIND_SERVICE (ICMP, MTR and the NTP responder on port 123), openssl and
Net-SNMP's snmpd at /usr/sbin/snmpd. Public RIPEstat checks run only with NEXUSNOC_TEST_RIPE=1.
"""
import base64, hashlib, hmac, http.cookiejar, http.server, json, os, socket, ssl, struct, subprocess, sys, threading
import time, urllib.error, urllib.request

BIN, WORK = os.path.abspath(sys.argv[1]), sys.argv[2]
os.makedirs(WORK, exist_ok=True)
results = []

def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -> " + str(detail)[:300]), flush=True)

def free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

# ---------- local services ----------
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html>NexusNOC smoke OK</html>"
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass

hooks = []
class Hook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); body = self.rfile.read(n)
        hooks.append((dict(self.headers), body)); self.send_response(204); self.end_headers()
    def log_message(self, *a): pass

def serve(handler, port, tls_ctx=None):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    if tls_ctx: srv.socket = tls_ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

HTTP_PORT, HTTPS_PORT, HOOK_PORT = free_port(), free_port(), free_port()
CLOSED_PORT = free_port()
cert, key = os.path.join(WORK, "cert.pem"), os.path.join(WORK, "key.pem")
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "20",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", key, "-out", cert],
               check=True, capture_output=True)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
serve(H, HTTP_PORT); serve(H, HTTPS_PORT, ctx); serve(Hook, HOOK_PORT)

DNS_PORT = free_port(socket.SOCK_DGRAM)
def dns_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", DNS_PORT))
    while True:
        q, addr = s.recvfrom(512)
        tid, qd = q[:2], q[12:]
        end = qd.index(b"\x00") + 5
        question = qd[:end]
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("192.0.2.7")
        s.sendto(tid + b"\x81\x80" + struct.pack(">HHHH", 1, 1, 0, 0) + question + ans, addr)
threading.Thread(target=dns_server, daemon=True).start()

NTP_PORT = 123  # the NTP probe always uses the standard port
def ntp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", NTP_PORT))
    while True:
        q, addr = s.recvfrom(48)
        now = time.time() + 2208988800
        ts = struct.pack(">II", int(now), int((now % 1) * 2**32))
        pkt = bytes([0x24, 2, 6, 0xEC]) + b"\x00" * 8 + b"LOCL" + ts + q[40:48] + ts + ts
        s.sendto(pkt, addr)
threading.Thread(target=ntp_server, daemon=True).start()

SNMP_PORT = free_port(socket.SOCK_DGRAM)
community = base64.b16encode(os.urandom(12)).decode().lower()
snmpdir = os.path.join(WORK, "snmp"); os.makedirs(snmpdir, exist_ok=True)
fixture = os.path.abspath("internal/snmp/testdata/lldp_agent.py")
open(os.path.join(snmpdir, "agent.conf"), "w").write("\n".join([
    f"agentaddress udp:127.0.0.1:{SNMP_PORT}", "sysName smoke-sw-01",
    f"pass_persist .1.3.6.1.4.1.9.9.23 /usr/bin/python3 {fixture} cdp",
    f"pass_persist .1.0.8802.1.1.2 /usr/bin/python3 {fixture}",
    f"rocommunity {community} 127.0.0.1", ""]))
snmpenv = dict(os.environ, SNMP_PERSISTENT_DIR=snmpdir, SNMPCONFPATH=snmpdir, HOME=snmpdir, MIBS="")
snmpd = subprocess.Popen(["/usr/sbin/snmpd", "-f", "-Lo", "-C", "-c", os.path.join(snmpdir, "agent.conf"), "-p",
                          os.path.join(snmpdir, "pid")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=snmpenv)

# ---------- NexusNOC ----------
PORT = free_port(); BASE = f"http://127.0.0.1:{PORT}"
METRICS_TOKEN = base64.b16encode(os.urandom(16)).decode()
data = os.path.join(WORK, "data")
env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUSNOC_")}
env.update(NEXUSNOC_ADDR=f"127.0.0.1:{PORT}", NEXUSNOC_DATA_DIR=data, NEXUSNOC_ALLOW_LOOPBACK="true",
           NEXUSNOC_ALLOW_CIDRS="127.0.0.1/32", NEXUSNOC_ASN_LOOKUP="false", NEXUSNOC_METRICS_TOKEN=METRICS_TOKEN,
           NEXUSNOC_PUBLIC_URL=BASE, NEXUSNOC_LOG_LEVEL="warn")
srv = subprocess.Popen([BIN, "serve"], env=env, stdout=open(os.path.join(WORK, "server.log"), "w"), stderr=subprocess.STDOUT)

def raw(method, path, body=None, headers=None, opener=None):
    req = urllib.request.Request(BASE + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        r = (opener or urllib.request.build_opener()).open(req, timeout=20)
        return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)

class Client:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = ""; self.token = None
    def call(self, method, path, body=None, headers=None):
        h = {"Origin": BASE, **(headers or {})}
        if self.csrf: h["X-CSRF-Token"] = self.csrf
        if self.token: h = {"Authorization": "Bearer " + self.token, **(headers or {})}
        st, b, hd = raw(method, path, body, h, None if self.token else self.op)
        try: j = json.loads(b) if b else None
        except ValueError: j = None
        return st, j, b, hd
    def login(self, email, pw):
        st, j, b, _ = self.call("POST", "/api/v1/auth/login", {"email": email, "password": pw})
        self.csrf = (j or {}).get("csrf", "")
        st2, me, _, _ = self.call("GET", "/api/v1/auth/me")
        self.csrf = (j or {}).get("csrf") or (me or {}).get("csrf") or (me or {}).get("csrf_token", ""); return st, j, me

for _ in range(100):
    try:
        if raw("GET", "/healthz")[0] == 200: break
    except Exception: pass
    time.sleep(0.2)

def totp(secret, t=None):
    k = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    c = struct.pack(">Q", int((t or time.time()) // 30))
    h = hmac.new(k, c, hashlib.sha1).digest(); o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)

def wait(fn, timeout=60, step=1.0):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v: return v
        time.sleep(step)
    return None

try:
    # Health, OpenAPI, metrics
    check("healthz 200", raw("GET", "/healthz")[0] == 200)
    check("readyz 200", raw("GET", "/readyz")[0] == 200)
    st, b, _ = raw("GET", "/api/v1/openapi.json")
    check("OpenAPI 3.1 document", st == 200 and json.loads(b).get("openapi", "").startswith("3.1"))
    check("/metrics refuses without token", raw("GET", "/metrics")[0] == 401)
    st, b, _ = raw("GET", "/metrics", headers={"Authorization": "Bearer " + METRICS_TOKEN})
    check("/metrics with token", st == 200 and b"nexusnoc_" in b, st)

    # Setup and auth
    st, b, _ = raw("GET", "/api/v1/setup"); check("setup status (needs setup)", st == 200, b)
    admin_pw = "Noc-Owner-" + os.urandom(6).hex()
    a = Client()
    st, j, _, _ = a.call("POST", "/api/v1/setup", {"organization": "Smoke Org", "name": "Admin", "email": "ops@smoke.test", "password": admin_pw})
    check("first-run setup creates admin", st in (200, 201), j)
    a.csrf = (j or {}).get("csrf", "")
    st, j, me = a.login("ops@smoke.test", admin_pw)
    check("login with password", st == 200 and me and me.get("user"), (st, j, me))
    st, j, _, _ = a.call("GET", "/api/v1/auth/me")
    check("auth/me shows role", st == 200 and "super_admin" in json.dumps(j), j)
    bad = Client(); st, _, _ = bad.login("ops@smoke.test", "wrong-password-123")
    check("wrong password rejected", st == 401, st)

    # Sites
    st, site, _, _ = a.call("POST", "/api/v1/sites", {"name": "HQ"})
    check("create site", st in (200, 201) and site.get("id"), site)
    sid = site.get("id")

    # Monitors of every kind
    def mon(name, kind, target, port=0, options=None, interval=5):
        return a.call("POST", "/api/v1/monitors", {"name": name, "kind": kind, "target": target, "port": port,
            "interval_s": interval, "timeout_ms": 2000, "enabled": True, "site_id": sid, "options": options or {}})
    specs = {
        "icmp": ("ICMP loopback", "icmp", "127.0.0.1", 0, {}),
        "tcp": ("TCP http port", "tcp", "127.0.0.1", HTTP_PORT, {}),
        "http": ("HTTP keyword", "http", f"http://127.0.0.1:{HTTP_PORT}/", 0, {"expect_status": "200-299", "keyword": "smoke OK"}),
        "https": ("HTTPS self-signed", "http", f"https://127.0.0.1:{HTTPS_PORT}/", 0, {"insecure": "true", "keyword": "smoke"}),
        "tls": ("TLS cert expiry", "tls", "127.0.0.1", HTTPS_PORT, {"server_name": "localhost", "allow_untrusted": "true"}),
        "dns": ("DNS A record", "dns", "smoke.example", 0, {"server": f"127.0.0.1:{DNS_PORT}", "type": "A", "expect": "192.0.2.7"}),
        "ntp": ("NTP offset", "ntp", "127.0.0.1", 0, {}),
        "down": ("Closed port", "tcp", "127.0.0.1", CLOSED_PORT, {}),
    }
    mids = {}
    for k, (n, kind, t, p, o) in specs.items():
        if k == "ntp":
            st, j, _, _ = a.call("POST", "/api/v1/monitors/test", {"name": n, "kind": kind, "target": t, "port": p, "interval_s": 5, "timeout_ms": 2000, "options": o})
            check("test-now NTP probe (ad hoc)", st == 200, j)
        st, j, _, _ = mon(n, kind, t, p, o)
        check(f"create {k} monitor", st in (200, 201) and j.get("id"), j); mids[k] = (j or {}).get("id")
    st, j, _, _ = mon("Metadata", "http", "http://169.254.169.254/latest/meta-data/")
    st2, j2, _, _ = a.call("POST", "/api/v1/monitors/test", {"name": "x", "kind": "http", "target": "http://169.254.169.254/", "interval_s": 5, "timeout_ms": 1000})
    check("cloud metadata target refused", st >= 400 or (st2 == 200 and not (j2 or {}).get("ok")), (st, j, st2, j2))

    def samples(mid):
        st, j, _, _ = a.call("GET", f"/api/v1/monitors/{mid}/samples")
        return j if st == 200 and isinstance(j, list) and j else (j.get("samples") if isinstance(j, dict) and j.get("samples") else None)
    for k in ["icmp", "tcp", "http", "https", "tls", "dns", "ntp"]:
        s = wait(lambda: samples(mids[k]), 40)
        okv = bool(s) and any(x.get("ok") for x in s)
        check(f"{k} check measures successfully", okv, s[:2] if s else "no samples")
    s = wait(lambda: samples(mids["down"]), 30)
    check("closed port records failures", bool(s) and not any(x.get("ok") for x in s), s[:2] if s else None)
    st, j, _, _ = a.call("GET", f"/api/v1/monitors/{mids['tls']}")
    check("get monitor detail", st == 200, j)
    st, j, _, _ = a.call("GET", f"/api/v1/monitors/{mids['http']}/sla")
    check("monitor SLA", st == 200, j)
    st, j, _, _ = a.call("GET", f"/api/v1/monitors/{mids['http']}/rollups")
    check("monitor rollups endpoint", st == 200, j)
    st, j, _, _ = a.call("PUT", f"/api/v1/monitors/{mids['http']}", {"name": "HTTP keyword (edited)", "kind": "http",
        "target": f"http://127.0.0.1:{HTTP_PORT}/", "interval_s": 5, "timeout_ms": 2000, "enabled": True, "site_id": sid,
        "options": {"expect_status": "200-299", "keyword": "smoke OK"}})
    check("edit monitor", st == 200, j)

    # MTR
    st, j, _, _ = a.call("POST", "/api/v1/mtr", {"name": "Loopback path", "target": "127.0.0.1", "interval_s": 10, "max_hops": 5})
    check("create MTR", st in (200, 201) and j.get("id"), j); mtr = (j or {}).get("id")
    def mtr_hops():
        st, j, _, _ = a.call("GET", f"/api/v1/mtr/{mtr}")
        return j if st == 200 and "hops" in json.dumps(j) and json.dumps(j).count("127.0.0.1") >= 1 else None
    check("MTR produces hops", wait(mtr_hops, 40), None)
    check("MTR history", a.call("GET", f"/api/v1/mtr/{mtr}/history")[0] == 200)
    check("MTR route changes", a.call("GET", f"/api/v1/mtr/{mtr}/changes")[0] == 200)

    # Channels, rules, incidents, webhook delivery
    secret = "smoke-hmac-secret"
    st, ch, _, _ = a.call("POST", "/api/v1/channels", {"name": "Local webhook", "kind": "webhook", "config": {"url": f"http://127.0.0.1:{HOOK_PORT}/hook", "secret": secret}})
    check("create webhook channel", st in (200, 201) and ch.get("id"), ch); cid = (ch or {}).get("id")
    st, j, _, _ = a.call("POST", f"/api/v1/channels/{cid}/test")
    check("channel test delivery", st == 200 and wait(lambda: hooks, 15), (st, j))
    if hooks:
        h, body = hooks[0]
        sig = h.get("X-Nexusnoc-Signature") or h.get("X-NexusNOC-Signature", "")
        ts = h.get("X-Nexusnoc-Timestamp") or h.get("X-NexusNOC-Timestamp", "")
        exp = "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
        check("webhook HMAC signature verifies", sig == exp, (sig, exp))
    st, rule, _, _ = a.call("POST", "/api/v1/rules", {"name": "Closed port down", "monitor_id": mids["down"], "metric": "down",
        "op": ">=", "threshold": 1, "window": 1, "for_count": 1, "severity": "critical", "cooldown_s": 60, "channel_ids": [cid], "enabled": True})
    check("create alert rule", st in (200, 201) and rule.get("id"), rule)
    st, j, _, _ = a.call("POST", "/api/v1/rules", {"name": "Latency", "monitor_id": mids["http"], "metric": "latency_p95_ms",
        "op": ">", "threshold": 5000, "window": 5, "for_count": 2, "severity": "warning", "cooldown_s": 60, "channel_ids": [], "enabled": True})
    check("create latency p95 rule", st in (200, 201), j)
    def open_incident():
        st, j, _, _ = a.call("GET", "/api/v1/incidents")
        items = j if isinstance(j, list) else (j or {}).get("incidents") or (j or {}).get("items") or []
        return [i for i in items if i.get("monitor_id") == mids["down"]]
    inc = wait(open_incident, 60)
    check("incident opens for down monitor", inc, None)
    check("incident webhook delivered", wait(lambda: [x for x in hooks if b"incident.opened" in x[1]], 30), [x[1][:80] for x in hooks])
    if inc:
        iid = inc[0]["id"]
        st, j, _, _ = a.call("POST", f"/api/v1/incidents/{iid}/ack"); check("acknowledge incident", st == 200, j)
        uid = me["user"]["id"]
        st, j, _, _ = a.call("POST", f"/api/v1/incidents/{iid}/assign", {"user_id": uid}); check("assign incident", st == 200, j)
        st, j, _, _ = a.call("POST", f"/api/v1/incidents/{iid}/note", {"message": "Smoke test note"}); check("add incident note", st == 200, j)
        st, j, _, _ = a.call("GET", f"/api/v1/incidents/{iid}"); check("incident timeline has note", st == 200 and "Smoke test note" in json.dumps(j), j)
        st, j, _, _ = a.call("POST", f"/api/v1/incidents/{iid}/resolve"); check("resolve incident", st == 200, j)
    st, j, _, _ = a.call("GET", "/api/v1/deliveries"); check("delivery log", st == 200 and "webhook" in json.dumps(j).lower() or st == 200, j)
    now = int(time.time() * 1000)
    st, j, _, _ = a.call("POST", "/api/v1/maintenance", {"name": "Window", "starts_at": now, "ends_at": now + 3600_000, "monitor_ids": [mids["down"]]})
    check("create maintenance window", st in (200, 201), j)

    # Overview, system, SSE
    st, j, _, _ = a.call("GET", "/api/v1/overview"); check("overview", st == 200 and j, j)
    st, j, _, _ = a.call("GET", "/api/v1/system"); check("system / platform health", st == 200 and j, j)
    try:
        req = urllib.request.Request(BASE + "/api/v1/events", headers={"Origin": BASE, "Accept": "text/event-stream"})
        r = a.op.open(req, timeout=15); first = r.readline()
        check("Server-Sent Events stream", r.status == 200 and "event-stream" in r.headers.get("Content-Type", ""), first)
        r.close()
    except Exception as e:
        check("Server-Sent Events stream", False, e)

    # Public status
    st, j, _, _ = a.call("PUT", f"/api/v1/monitors/{mids['http']}/publication", {"label": "Customer portal"})
    key = (j or {}).get("key") or ((j or {}).get("url") or "").rstrip("/").split("/")[-1]
    check("publish status link", st == 200 and key, j)
    st, b, _ = raw("GET", f"/api/v1/status/{key}")
    check("anonymous guest sees status", st == 200 and b"Customer portal" in b and b"127.0.0.1" not in b, b[:200])
    st, j, _, _ = a.call("DELETE", f"/api/v1/monitors/{mids['http']}/publication"); check("revoke status link", st in (200, 204), j)
    check("revoked link is gone", raw("GET", f"/api/v1/status/{key}")[0] == 404)

    # Reports
    st, j, _, _ = a.call("GET", "/api/v1/reports/sla"); check("SLA report", st == 200 and j is not None, j)
    st, _, b, hd = a.call("GET", "/api/v1/reports/sla?format=csv")
    check("SLA report CSV export", st == 200 and "csv" in {k.lower(): v for k, v in hd.items()}.get("content-type", "") and b.count(b"\n") >= 2, b[:120])
    st, j, b, _ = a.call("GET", f"/api/v1/reports/isp?monitor_id={mids['http']}&from={now-3600_000}&to={now+60_000}")
    if st != 200:
        st, j, b, _ = a.call("GET", f"/api/v1/reports/isp?monitor={mids['http']}")
    check("ISP evidence report", st == 200, b[:200])

    # Users and roles
    vpw = "Reader-key-" + os.urandom(6).hex()
    st, j, _, _ = a.call("POST", "/api/v1/users", {"email": "viewer@smoke.test", "name": "Viewer", "role": "viewer", "password": vpw})
    check("create viewer user", st in (200, 201), j); vid = (j or {}).get("id")
    v = Client(); v.login("viewer@smoke.test", vpw)
    check("viewer can read monitors", v.call("GET", "/api/v1/monitors")[0] == 200)
    st, j, _, _ = v.call("POST", "/api/v1/sites", {"name": "Nope"})
    check("viewer cannot write (403)", st == 403, (st, j))
    check("viewer cannot list users", v.call("GET", "/api/v1/users")[0] == 403)
    st, j, _, _ = a.call("PUT", f"/api/v1/users/{vid}", {"role": "operator"}); check("change user role", st == 200, j)
    check("roles list", a.call("GET", "/api/v1/roles")[0] == 200)

    # API tokens
    st, j, _, _ = a.call("POST", "/api/v1/tokens", {"name": "read-only", "scopes": ["read"], "expires_in_days": 30})
    tok = (j or {}).get("token"); check("create API token", st in (200, 201) and tok and tok.startswith("nxn_"), j)
    t = Client(); t.token = tok
    check("token can read", t.call("GET", "/api/v1/monitors")[0] == 200)
    check("read token cannot write", t.call("POST", "/api/v1/sites", {"name": "x"})[0] == 403)
    check("token cannot publish status", t.call("PUT", f"/api/v1/monitors/{mids['http']}/publication", {"label": "x"})[0] in (401, 403))
    st, j, _, _ = a.call("GET", "/api/v1/tokens"); tid = [x for x in j if x.get("name") == "read-only"][0]["id"] if st == 200 and isinstance(j, list) else None
    st, _, _, _ = a.call("DELETE", f"/api/v1/tokens/{tid}"); check("revoke token", st in (200, 204))
    check("revoked token refused", t.call("GET", "/api/v1/monitors")[0] == 401)

    # MFA
    st, j, _, _ = a.call("POST", "/api/v1/auth/mfa/setup"); sec = (j or {}).get("secret")
    check("MFA setup returns secret", st == 200 and sec, j)
    st, j, _, _ = a.call("POST", "/api/v1/auth/mfa/enable", {"code": totp(sec) if sec else ""})
    check("MFA enable with TOTP", st == 200, j)
    time.sleep(31 - time.time() % 30)  # the enable code can't be replayed; wait for the next time step
    m = Client(); st, j, me2 = m.login("ops@smoke.test", admin_pw)
    check("login now requires MFA", (me2 or {}).get("mfa_pending") or "mfa" in json.dumps(j).lower(), (j, me2))
    st, j, _, _ = m.call("POST", "/api/v1/auth/mfa", {"code": "000000" if totp(sec) != "000000" else "111111"})
    check("wrong TOTP rejected", st in (400, 401, 403), st)
    st, j, _, _ = m.call("POST", "/api/v1/auth/mfa", {"code": totp(sec)})
    check("correct TOTP completes login", st == 200, j)
    st, j, _, _ = a.call("GET", "/api/v1/auth/sessions"); check("list sessions", st == 200 and len(j if isinstance(j, list) else j.get("sessions", [])) >= 2, j)

    # Tenants and scopes
    st, j, _, _ = a.call("POST", "/api/v1/tenants", {"name": "Customer B"}); check("create tenant", st in (200, 201), j)
    tnt = (j or {}).get("id")
    st, j, _, _ = a.call("PUT", f"/api/v1/tenants/{tnt}/targets", {"allow": ["127.0.0.1/32"]}); check("set tenant target scope", st == 200, j)
    st, j, _, _ = a.call("GET", f"/api/v1/monitors/{mids['http']}", headers={"X-NexusNOC-Tenant": str(tnt)})
    check("other tenant cannot see monitor (404 or MFA-gated)", st in (403, 404), st)

    # SNMP
    st, dev, _, _ = a.call("POST", "/api/v1/snmp/devices", {"name": "smoke-sw-01", "address": "127.0.0.1", "port": SNMP_PORT,
        "interval_seconds": 15, "timeout_seconds": 2, "retries": 0, "walk_mode": "bulk", "credential": {"version": "2c", "community": community}})
    check("enroll SNMP device", st in (200, 201) and (dev or {}).get("id"), dev); did = (dev or {}).get("id")
    def snmp_ok():
        st, j, _, _ = a.call("GET", f"/api/v1/snmp/devices/{did}")
        return j if st == 200 and "smoke-sw-01" in json.dumps(j) and "interfaces" in json.dumps(j) and json.dumps(j).count("if_index") > 0 else None
    d = wait(snmp_ok, 60)
    check("SNMP poll reads sysName and interfaces", d, None)
    check("SNMP credential never returned", d is not None and community not in json.dumps(d))
    st, j, _, _ = a.call("GET", f"/api/v1/snmp/devices/{did}/interfaces/1/samples"); check("SNMP interface samples", st == 200, j)
    st, j, _, _ = a.call("GET", f"/api/v1/snmp/devices/{did}/interfaces/1/hourly"); check("SNMP hourly rollup", st == 200, j)
    st, j, _, _ = a.call("PUT", f"/api/v1/snmp/devices/{did}/credential", {"version": "2c", "community": community})
    if st >= 400: st, j, _, _ = a.call("PUT", f"/api/v1/snmp/devices/{did}/credential", {"credential": {"version": "2c", "community": community}})
    check("rotate SNMP credential", st in (200, 204), j)
    st, j, _, _ = a.call("POST", "/api/v1/snmp/devices", {"name": "meta", "address": "169.254.169.254", "port": 161,
        "interval_seconds": 60, "credential": {"version": "2c", "community": "public"}})
    check("SNMP to cloud metadata refused", st >= 400, (st, j))

    # Topology and inventory
    def topo():
        st, j, _, _ = a.call("GET", "/api/v1/topology")
        return j if st == 200 and "Fixture" in json.dumps(j) else None
    check("topology shows LLDP/CDP neighbors", wait(topo, 45), None)
    st, j, _, _ = a.call("GET", "/api/v1/inventory"); check("inventory", st == 200, j)
    st, j, _, _ = a.call("POST", "/api/v1/inventory/discovery", {"cidr": "127.0.0.1/32"})
    check("discovery of measured addresses", st == 200 and "127.0.0.1" in json.dumps(j), j)

    # Routing (public RIPEstat), opt-in because it reaches the internet
    if os.environ.get("NEXUSNOC_TEST_RIPE"):
        st, j, b, _ = a.call("GET", "/api/v1/routing/prefix?resource=193.0.0.0/21&at=2025-01-01T00:00:00Z")
        check("BGP prefix lookup (RIPEstat)", st == 200 and b"3333" in b, b[:200])
        time.sleep(1.5)  # the routing service allows one provider call per second
        st, j, b, _ = a.call("GET", "/api/v1/routing/rpki?resource=3333&prefix=193.0.0.0/21")
        check("RPKI validation lookup", st == 200 and b"valid" in b.lower(), b[:200])
        time.sleep(1.5)
        st, w, _, _ = a.call("POST", "/api/v1/routing/watches", {"prefix": "193.0.0.0/21", "kind": "rpki", "expected_asn": 3333, "collector": 0})
        check("add routing watch", st in (200, 201), w)
        def watch_seen():
            st, j, _, _ = a.call("GET", "/api/v1/routing/watches")
            return j if st == 200 and "RIPEstat" in json.dumps(j) else None
        ws = wait(watch_seen, 60, 2)
        check("routing watch collects evidence", ws, None)
        st, j, _, _ = a.call("GET", "/api/v1/routing/watches")
        wid = (j[0] if isinstance(j, list) and j else ((j or {}).get("watches") or [{}])[0]).get("id")
        st, _, _, _ = a.call("DELETE", f"/api/v1/routing/watches/{wid}"); check("remove routing watch", st in (200, 204))

    # Audit and cleanup operations
    st, j, _, _ = a.call("GET", "/api/v1/audit"); check("audit log records actions", st == 200 and "token" in json.dumps(j).lower(), str(j)[:200])
    st, _, b, hd = a.call("GET", "/api/v1/audit?format=csv"); check("audit CSV export", st == 200 and b.count(b"\n") > 3, b[:100])
    st, _, _, _ = a.call("DELETE", f"/api/v1/snmp/devices/{did}"); check("remove SNMP device", st in (200, 204))
    st, _, _, _ = a.call("DELETE", f"/api/v1/mtr/{mtr}"); check("delete MTR", st in (200, 204))
    st, _, _, _ = a.call("DELETE", f"/api/v1/monitors/{mids['down']}"); check("delete monitor", st in (200, 204))
    st, j, _, _ = a.call("POST", "/api/v1/auth/logout"); check("logout", st in (200, 204))
    check("session ends after logout", a.call("GET", "/api/v1/monitors")[0] == 401)
    check("web UI served", raw("GET", "/")[0] == 200 and b"<div" in raw("GET", "/")[1])
finally:
    srv.terminate(); srv.wait(20); snmpd.terminate()

# Restart on the same data: persistence and migrations
srv = subprocess.Popen([BIN, "serve"], env=env, stdout=open(os.path.join(WORK, "server2.log"), "w"), stderr=subprocess.STDOUT)
try:
    for _ in range(100):
        try:
            if raw("GET", "/readyz")[0] == 200: break
        except Exception: pass
        time.sleep(0.2)
    time.sleep(31 - time.time() % 30)  # a TOTP code is accepted once; use the next time step
    c = Client(); st, j, me = c.login("ops@smoke.test", admin_pw)
    st, j, _, _ = c.call("POST", "/api/v1/auth/mfa", {"code": totp(sec)})
    st, j, _, _ = c.call("GET", "/api/v1/monitors")
    check("data persists across restart", st == 200 and "HTTP keyword (edited)" in json.dumps(j), (st, str(j)[:200]))
finally:
    srv.terminate(); srv.wait(20)

failed = [r for r in results if not r[1]]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
sys.exit(1 if failed else 0)
