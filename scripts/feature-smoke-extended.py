#!/usr/bin/env python3
"""End-to-end checks for features feature-smoke.py doesn't cover, against real servers on loopback.

Covers incident recovery and its webhook, maintenance and dependency suppression, tenant isolation by id, probe agents,
syslog and SNMP trap intake, active discovery scans, routing watch CRUD and an active/passive HA failover.
Usage, from the repository root: python3 scripts/feature-smoke-extended.py bin/nexusnoc /tmp/work
Linux only. Needs Net-SNMP's snmpd at /usr/sbin/snmpd and snmptrap. Agent checks target this host's own first non-loopback
address (hostname -I), because agents may not probe loopback; nothing outside this host is contacted except the
public RIPEstat API when a routing watch is added (its result isn't checked)."""
import base64, http.cookiejar, http.server, json, os, socket, subprocess, sys, threading, time, urllib.error, urllib.request, secrets

BIN, WORK = os.path.abspath(sys.argv[1]), sys.argv[2]
os.makedirs(WORK, exist_ok=True)
results = []
procs = []
def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -> " + str(detail)[:400]), flush=True)
def free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
def wait(fn, timeout=60, step=1.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            v = fn()
        except Exception:
            v = None
        if v: return v
        time.sleep(step)
    return None

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"ok"; self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
hooks = []
class Hook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); hooks.append(self.rfile.read(n)); self.send_response(204); self.end_headers()
    def log_message(self, *a): pass
def serve(handler, port):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start(); return srv
HTTP_PORT, HOOK_PORT = free_port(), free_port()
serve(H, HTTP_PORT); serve(Hook, HOOK_PORT)
# the container's own non-loopback address, for agent checks (agents may not target loopback)
OWN_IP = subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()[0]
_s = socket.socket(); _s.bind((OWN_IP, 0)); OWN_PORT = _s.getsockname()[1]; _s.close()
_own = http.server.ThreadingHTTPServer((OWN_IP, OWN_PORT), H); threading.Thread(target=_own.serve_forever, daemon=True).start()

SNMP_PORT = free_port(socket.SOCK_DGRAM)
community = secrets.token_hex(12)
snmpdir = os.path.join(WORK, "snmp"); os.makedirs(snmpdir, exist_ok=True)
open(os.path.join(snmpdir, "agent.conf"), "w").write(f"agentaddress udp:127.0.0.1:{SNMP_PORT}\nsysName ext-sw\nrocommunity {community} 127.0.0.1\n")
procs.append(subprocess.Popen(["/usr/sbin/snmpd", "-f", "-Lo", "-C", "-c", os.path.join(snmpdir, "agent.conf"), "-p", os.path.join(snmpdir, "pid")],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ, SNMP_PERSISTENT_DIR=snmpdir, SNMPCONFPATH=snmpdir, HOME=snmpdir, MIBS="")))

base_env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUSNOC_")}
def start(name, port, extra, args=("serve",)):
    env = dict(base_env, NEXUSNOC_ADDR=f"127.0.0.1:{port}", NEXUSNOC_DATA_DIR=os.path.join(WORK, name), NEXUSNOC_ALLOW_LOOPBACK="true",
               NEXUSNOC_ALLOW_CIDRS="127.0.0.1/32", NEXUSNOC_ASN_LOOKUP="false", NEXUSNOC_PUBLIC_URL=f"http://127.0.0.1:{port}", NEXUSNOC_LOG_LEVEL="info")
    env.update(extra)
    p = subprocess.Popen([BIN, *args], env=env, stdout=open(os.path.join(WORK, name + ".log"), "a"), stderr=subprocess.STDOUT)
    procs.append(p); return p

def raw(base, method, path, body=None, headers=None, opener=None, timeout=20):
    req = urllib.request.Request(base + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        r = (opener or urllib.request.build_opener()).open(req, timeout=timeout); return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

class Client:
    def __init__(self, base):
        self.base = base; self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar)); self.csrf = ""
    def call(self, method, path, body=None, headers=None):
        h = {"Origin": self.base, **(headers or {})}
        if self.csrf: h["X-CSRF-Token"] = self.csrf
        st, b = raw(self.base, method, path, body, h, self.op)
        try: j = json.loads(b) if b else None
        except ValueError: j = None
        return st, j
    def login(self, email, pw):
        st, j = self.call("POST", "/api/v1/auth/login", {"email": email, "password": pw})
        self.csrf = (j or {}).get("csrf", ""); return st, j

def ready(base, timeout=40):
    return wait(lambda: raw(base, "GET", "/readyz", timeout=2)[0] == 200, timeout, 0.2)

try:
    # ---------------- Server A: alerts, maintenance, tenants, agents, syslog/traps, scans ----------------
    PA = free_port(); A = f"http://127.0.0.1:{PA}"
    SYSLOG, TRAP = free_port(socket.SOCK_DGRAM), free_port(socket.SOCK_DGRAM)
    start("a", PA, {"NEXUSNOC_SYSLOG_ADDR": f"127.0.0.1:{SYSLOG}", "NEXUSNOC_TRAP_ADDR": f"127.0.0.1:{TRAP}", "NEXUSNOC_ALLOW_CIDRS": "127.0.0.0/24"})
    check("server A ready", ready(A))
    pw = "Ext-Owner-" + secrets.token_hex(6)
    a = Client(A)
    st, j = a.call("POST", "/api/v1/setup", {"organization": "Ext Org", "name": "Admin", "email": "ops@ext.test", "password": pw})
    check("setup", st in (200, 201), j)
    st, j = a.login("ops@ext.test", pw); check("login", st == 200, j)
    st, me = a.call("GET", "/api/v1/auth/me"); tenant_a = me["user"].get("tenant_id") or me.get("tenant", {}).get("id")

    st, ch = a.call("POST", "/api/v1/channels", {"name": "hook", "kind": "webhook", "config": {"url": f"http://127.0.0.1:{HOOK_PORT}/h", "secret": "s3cret-value"}})
    check("webhook channel", st in (200, 201), ch); cid = ch["id"]

    # recovery: monitor a closed port, open it later
    flap_port = free_port()
    def mon(name, port, opts=None, agent=None, interval=2):
        body = {"name": name, "kind": "tcp", "target": "127.0.0.1", "port": port, "interval_s": interval, "timeout_ms": 1000, "enabled": True, "options": opts or {}}
        if agent: body["agent_id"] = agent
        return a.call("POST", "/api/v1/monitors", body)
    st, flap = mon("Flapping service", flap_port); check("create flapping monitor", st in (200, 201), flap)
    st, rule = a.call("POST", "/api/v1/rules", {"name": "flap down", "monitor_id": flap["id"], "metric": "down", "op": ">=", "threshold": 1,
        "window": 1, "for_count": 1, "severity": "critical", "cooldown_s": 0, "channel_ids": [cid], "enabled": True})
    check("rule on flapping monitor", st in (200, 201), rule)
    def incs(mid, status=None):
        st, j = a.call("GET", "/api/v1/incidents" + ("?status=" + status if status else ""))
        items = j if isinstance(j, list) else (j or {}).get("incidents") or (j or {}).get("items") or []
        return [i for i in items if i.get("monitor_id") == mid]
    check("incident opens while port closed", wait(lambda: [i for i in incs(flap["id"]) if i.get("status") == "open"], 40))
    check("opened webhook", wait(lambda: [h for h in hooks if b"incident.opened" in h], 20))
    srv_flap = serve(H, flap_port)
    check("incident auto-resolves on recovery", wait(lambda: [i for i in incs(flap["id"]) if i.get("status") == "resolved"], 60), incs(flap["id"]))
    check("resolved webhook", wait(lambda: [h for h in hooks if b"incident.resolved" in h], 30), [h[:80] for h in hooks])

    # maintenance suppression
    mport = free_port()
    st, mm = mon("In maintenance", mport); now = int(time.time() * 1000)
    st, mw = a.call("POST", "/api/v1/maintenance", {"name": "planned", "starts_at": now - 1000, "ends_at": now + 3600_000, "monitor_ids": [mm["id"]]})
    check("maintenance window created", st in (200, 201), mw)
    a.call("POST", "/api/v1/rules", {"name": "maint down", "monitor_id": mm["id"], "metric": "down", "op": ">=", "threshold": 1,
        "window": 1, "for_count": 1, "severity": "critical", "cooldown_s": 0, "channel_ids": [], "enabled": True})
    # dependency suppression: child depends on a down parent
    pport, cport = free_port(), free_port()
    st, parent = mon("Parent router", pport)
    st, child = mon("Child host", cport, {"depends_on": str(parent["id"])})
    check("child monitor with depends_on", st in (200, 201), child)
    # a parent counts as down after two lost checks in a row, so the child's rule needs for_count >= 2
    for m in (parent, child):
        a.call("POST", "/api/v1/rules", {"name": "dep " + m["name"], "monitor_id": m["id"], "metric": "down", "op": ">=", "threshold": 1,
            "window": 1, "for_count": 3, "severity": "critical", "cooldown_s": 0, "channel_ids": [], "enabled": True})
    check("parent incident opens", wait(lambda: incs(parent["id"]), 40))
    time.sleep(8)
    check("maintenance suppresses incident", not incs(mm["id"]), incs(mm["id"]))
    # With alert correlation on (the default) the child's alert is kept as a silent child of the parent's
    # incident instead of being dropped; either way it must not stand as an incident of its own.
    roots = {i["id"] for i in incs(parent["id"])}
    check("dependency suppresses child incident",
          all(i.get("correlation") == "child" and i.get("root_incident_id") in roots for i in incs(child["id"])), incs(child["id"]))

    # tenants: B's admin can't see A's objects
    st, tb = a.call("POST", "/api/v1/tenants", {"name": "Tenant B"}); check("create tenant B", st in (200, 201), tb)
    bpw = "Ten-B-" + secrets.token_hex(6)
    st, ub = a.call("POST", "/api/v1/users", {"email": "b@ext.test", "name": "B admin", "role": "tenant_admin", "password": bpw}, {"X-NexusNOC-Tenant": str(tb["id"])})
    check("create tenant B admin", st in (200, 201), ub)
    b = Client(A); st, _ = b.login("b@ext.test", bpw); check("tenant B login", st == 200)
    st, j = b.call("GET", f"/api/v1/monitors/{flap['id']}"); check("tenant B gets 404 for A's monitor", st == 404, (st, j))
    st, j = b.call("PUT", f"/api/v1/monitors/{flap['id']}", {"name": "x", "kind": "tcp", "target": "127.0.0.1", "port": 1, "interval_s": 5})
    check("tenant B cannot edit A's monitor", st == 404, (st, j))
    st, j = b.call("DELETE", f"/api/v1/channels/{cid}"); check("tenant B cannot delete A's channel", st == 404, (st, j))
    st, j = b.call("GET", "/api/v1/monitors"); check("tenant B monitor list is empty", st == 200 and not j, j)
    st, j = b.call("GET", "/api/v1/audit"); check("tenant B audit has only tenant B rows", st == 200 and j and all(x.get("tenant_id") == tb["id"] for x in j), str(j)[:200])
    st, j = b.call("GET", "/api/v1/tenants"); check("tenant admin cannot list tenants", st == 403, (st, j))

    # probe agent
    st, ag = a.call("POST", "/api/v1/agents", {"name": "branch-1"}); check("create agent", st == 201 and ag.get("enroll_token", "").startswith("nne_"), ag)
    agent_state = os.path.join(WORK, "agent-state")
    ap = start("agent", 0, {"NEXUSNOC_AGENT_SERVER": A, "NEXUSNOC_AGENT_TOKEN": ag["enroll_token"], "NEXUSNOC_AGENT_STATE": agent_state,
                            "NEXUSNOC_ALLOW_CIDRS": OWN_IP + "/32"}, ("agent",))
    def enrolled():
        st, j = a.call("GET", "/api/v1/agents"); return [x for x in j if x["id"] == ag["agent"]["id"] and x.get("enrolled_at") and x.get("last_seen")]
    check("agent enrols", wait(enrolled, 30), a.call("GET", "/api/v1/agents"))
    check("agent credential saved 0600", wait(lambda: [f for f in os.listdir(agent_state) if oct(os.stat(os.path.join(agent_state, f)).st_mode & 0o077) == "0o0"], 10), os.listdir(agent_state) if os.path.isdir(agent_state) else None)
    st, am = a.call("POST", "/api/v1/monitors", {"name": "Via agent", "kind": "http", "target": f"http://{OWN_IP}:{OWN_PORT}/", "interval_s": 5,
        "timeout_ms": 2000, "enabled": True, "agent_id": ag["agent"]["id"], "options": {"keyword": "ok"}})
    st2, lo = mon("agent loopback", HTTP_PORT, agent=ag["agent"]["id"])
    check("agent check to loopback refused (documented)", st2 == 400, (st2, lo)); check("monitor assigned to agent", st in (200, 201) and am.get("agent_id") == ag["agent"]["id"], am)
    def agent_samples():
        st, j = a.call("GET", f"/api/v1/monitors/{am['id']}/samples")
        s = j if isinstance(j, list) else (j or {}).get("samples") or []
        return [x for x in s if x.get("ok")]
    check("agent reports successful results", wait(agent_samples, 75, 2), None)
    st, j = a.call("POST", "/api/v1/monitors", {"name": "agent meta", "kind": "http", "target": "http://169.254.169.254/", "interval_s": 30, "agent_id": ag["agent"]["id"]})
    check("agent check to cloud metadata refused", st == 400, (st, j))
    cred = None
    for f in os.listdir(agent_state):
        try:
            t = open(os.path.join(agent_state, f)).read()
            if "nna_" in t: cred = t[t.index("nna_"):].split('"')[0].split()[0]
        except Exception: pass
    st, j = a.call("DELETE", f"/api/v1/agents/{ag['agent']['id']}"); check("revoke agent", st in (200, 204), (st, j))
    if cred:
        st, _ = raw(A, "GET", "/api/v1/agent/assignments", headers={"Authorization": "Bearer " + cred})
        check("revoked agent credential refused", st == 401, st)
    st, _ = raw(A, "POST", "/api/v1/agent/enroll", {"token": ag["enroll_token"]}); check("enrol token is single use", st in (400, 401, 403), st)
    ap.terminate()

    # syslog + traps from an enrolled device
    st, dev = a.call("POST", "/api/v1/snmp/devices", {"name": "ext-sw", "address": "127.0.0.1", "port": SNMP_PORT, "interval_seconds": 30,
        "credential": {"version": "2c", "community": community}})
    check("enrol device for logs", st in (200, 201), dev)
    time.sleep(32)  # enrolment changes reach the receiver within 30 s
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b"<13>Dec 15 07:00:00 ext-sw sshd[1]: e2e syslog line \x1b[31mred", ("127.0.0.1", SYSLOG))
    s.sendto(b"<165>1 2026-12-15T07:00:00Z ext-sw app - ID47 - rfc5424 e2e message", ("127.0.0.1", SYSLOG))
    tr = subprocess.run(["snmptrap", "-v", "2c", "-c", community, f"127.0.0.1:{TRAP}", "", ".1.3.6.1.6.3.1.1.5.3", ".1.3.6.1.2.1.2.2.1.1.1", "i", "1"],
                        capture_output=True, env=dict(os.environ, MIBS=""))
    subprocess.run(["snmptrap", "-v", "2c", "-c", "wrong-community", f"127.0.0.1:{TRAP}", "", ".1.3.6.1.6.3.1.1.5.3"], capture_output=True, env=dict(os.environ, MIBS=""))
    def evs(kind):
        st, j = a.call("GET", "/api/v1/device-events?kind=" + kind); return (j or {}).get("events") or []
    sy = wait(lambda: len(evs("syslog")) >= 2 and evs("syslog"), 15)
    check("syslog 3164 + 5424 stored", sy, evs("syslog"))
    check("control chars stripped from syslog", sy and all("\x1b" not in json.dumps(e) and "\\u001b" not in json.dumps(e) for e in sy), sy)
    tp = wait(lambda: evs("trap"), 15)
    check("v2c trap stored", tp, (tr.returncode, tr.stderr[:200], evs("trap")))
    check("wrong-community trap dropped", tp is None or len(tp) == 1, tp)
    st, j = a.call("GET", "/api/v1/device-events"); check("listeners reported on", (j or {}).get("listening") == {"syslog": True, "trap": True}, j)
    st, j = b.call("GET", "/api/v1/device-events"); check("tenant B sees no device events", st == 200 and not (j or {}).get("events"), j)

    # active discovery scan
    st, sc = a.call("POST", "/api/v1/inventory/scans", {"cidr": "127.0.0.1/32", "ports": [HTTP_PORT]})
    check("start active scan", st == 202, (st, sc))
    def scan_done():
        st, j = a.call("GET", f"/api/v1/inventory/scans/{sc['id']}")
        return j if j and (j.get("scan") or j).get("status") not in ("running", None) else None
    d = wait(scan_done, 30)
    check("scan finds open port", d and str(HTTP_PORT) in json.dumps(d.get("hits")), d)
    st, j = a.call("POST", "/api/v1/inventory/scans", {"cidr": "192.0.2.0/30", "ports": [80]})
    if st == 202:
        dd = wait(lambda: (lambda r: r if r and (r.get("scan") or r).get("status") != "running" else None)(a.call("GET", f"/api/v1/inventory/scans/{j['id']}")[1]), 20)
        check("scan outside allowed range touches nothing", dd and not dd.get("hits") and (dd.get("scan") or dd).get("skipped") == 4, dd)
    else:
        check("scan outside allowed range refused", st == 400, (st, j))
    st, j = b.call("GET", f"/api/v1/inventory/scans/{sc['id']}"); check("tenant B cannot read A's scan", st == 404, st)
    # a loopback /24 sweep runs long enough to be stopped; tenant B can't stop it
    st, big = a.call("POST", "/api/v1/inventory/scans", {"cidr": "127.0.0.0/24", "ports": list(range(1, 9))})
    check("start loopback /24 scan", st == 202, (st, big))
    if st == 202:
        st, j = b.call("DELETE", f"/api/v1/inventory/scans/{big['id']}"); check("tenant B cannot stop A's scan", st in (404, 409), (st, j))
        st, j = a.call("DELETE", f"/api/v1/inventory/scans/{big['id']}"); check("stop running scan", st == 204, (st, j))
        dd = wait(lambda: (lambda r: r if r and r["scan"]["status"] != "running" else None)(a.call("GET", f"/api/v1/inventory/scans/{big['id']}")[1]), 20)
        check("stopped scan reads cancelled", dd and dd["scan"]["status"] == "cancelled", dd and dd["scan"])

    # routing watch CRUD (evidence needs the public RIPEstat API)
    st, w = a.call("POST", "/api/v1/routing/watches", {"prefix": "193.0.0.0/21", "kind": "rpki", "expected_asn": 3333})
    check("add routing watch", st in (200, 201), (st, w))
    st, j = a.call("GET", "/api/v1/routing/watches"); check("list routing watches", st == 200 and j, j)
    if w and w.get("id"):
        st, _ = a.call("DELETE", f"/api/v1/routing/watches/{w['id']}"); check("delete routing watch", st in (200, 204), st)
    st, j = a.call("POST", "/api/v1/routing/watches", {"prefix": "not-a-prefix", "kind": "rpki"}); check("bad prefix refused", st == 400, (st, j))
finally:
    pass

try:
    # ---------------- HA pair ----------------
    P1, P2 = free_port(), free_port()
    key, tok = secrets.token_hex(32), secrets.token_hex(32)
    ha = {"NEXUSNOC_SECRET_KEY": key, "NEXUSNOC_HA_TOKEN": tok, "NEXUSNOC_HA_SYNC_S": "10", "NEXUSNOC_HA_CHECK_S": "2", "NEXUSNOC_HA_FAILOVER_CHECKS": "2"}
    H1, H2 = f"http://127.0.0.1:{P1}", f"http://127.0.0.1:{P2}"
    prim = start("ha1", P1, dict(ha, NEXUSNOC_HA_ROLE="primary", NEXUSNOC_HA_PEER=H2))
    check("HA primary ready", ready(H1))
    stby = start("ha2", P2, dict(ha, NEXUSNOC_HA_ROLE="standby", NEXUSNOC_HA_PEER=H1))
    check("standby healthz 200", wait(lambda: raw(H2, "GET", "/healthz", timeout=2)[0] == 200, 20, 0.3))
    check("standby readyz 503 while passive", raw(H2, "GET", "/readyz")[0] == 503)
    check("standby refuses API while passive", raw(H2, "GET", "/api/v1/setup")[0] == 503)
    check("HA snapshot refuses without token", raw(H1, "GET", "/api/v1/ha/snapshot")[0] in (401, 403))
    hpw = "Ha-Owner-" + secrets.token_hex(6)
    h = Client(H1)
    st, j = h.call("POST", "/api/v1/setup", {"organization": "HA Org", "name": "Admin", "email": "ha@ext.test", "password": hpw}); h.login("ha@ext.test", hpw)
    st, mj = h.call("POST", "/api/v1/monitors", {"name": "HA replicated", "kind": "tcp", "target": "127.0.0.1", "port": HTTP_PORT, "interval_s": 5})
    check("primary creates monitor", st in (200, 201), mj)
    st, j = h.call("POST", "/api/v1/channels", {"name": "sealed", "kind": "webhook", "config": {"url": f"http://127.0.0.1:{HOOK_PORT}/ha", "secret": "ha-secret"}})
    time.sleep(25)  # at least one sync after the writes
    st, j = raw(H1, "GET", "/api/v1/ha/status", headers={"Authorization": "Bearer " + tok}); check("HA status with token", st == 200, (st, j[:200]))
    prim.terminate(); prim.wait(20)
    check("standby takes over after primary stops", ready(H2, 60))
    g = Client(H2); st, _ = g.login("ha@ext.test", hpw); check("login on promoted standby", st == 200)
    st, j = g.call("GET", "/api/v1/monitors"); check("replicated monitor present", st == 200 and "HA replicated" in json.dumps(j), j)
    st, j = g.call("GET", "/api/v1/channels"); cl = [c for c in (j or []) if c.get("name") == "sealed"]
    check("replicated channel present", cl, j)
    if cl:
        st, j = g.call("POST", f"/api/v1/channels/{cl[0]['id']}/test")
        check("sealed channel secret readable after failover", st == 200 and wait(lambda: [x for x in hooks if b"test" in x.lower()], 10), (st, j))
    # fencing: an old primary that finds its peer active refuses to start
    prim2 = start("ha1", P1, dict(ha, NEXUSNOC_HA_ROLE="primary", NEXUSNOC_HA_PEER=H2))
    try:
        rc = prim2.wait(30)
    except subprocess.TimeoutExpired:
        rc = None
    check("old primary refuses to start while peer is active", rc not in (None, 0), rc)
finally:
    for p in procs:
        if p.poll() is None:
            p.terminate()
            try: p.wait(15)
            except subprocess.TimeoutExpired: p.kill()

failed = [r for r in results if not r[1]]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
sys.exit(1 if failed else 0)
