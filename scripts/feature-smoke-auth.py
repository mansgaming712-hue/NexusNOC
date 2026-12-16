#!/usr/bin/env python3
"""End-to-end checks of authentication, roles, SNMPv3, SNMP alert rules, IPv6 MTR and native hybrid TLS on loopback.

Usage, from the repository root: python3 scripts/feature-smoke-auth.py bin/nexusnoc /tmp/work [PQ_DIALER]
Needs root or CAP_NET_RAW, and Net-SNMP's snmpd at /usr/sbin/snmpd. PQ_DIALER is an optional program taking
ADDR CURVE(hybrid|x25519) CA_FILE and printing "OK <curve>" or "ERR <reason>"; without it the TLS checks are skipped."""
import base64, hashlib, hmac, http.cookiejar, json, os, socket, struct, subprocess, sys, time, urllib.error, urllib.request, secrets, ssl
BIN, WORK = os.path.abspath(sys.argv[1]), sys.argv[2]
PQ = sys.argv[3] if len(sys.argv) > 3 else ""  # optional TLS dialer: prints "OK <curve>" or "ERR <reason>"
os.makedirs(WORK, exist_ok=True); results = []; procs = []
def check(name, ok, detail=""):
    results.append((name, bool(ok))); print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -> " + str(detail)[:400]), flush=True)
def free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
def wait(fn, timeout=60, step=1.0):
    end = time.time() + timeout
    while time.time() < end:
        try: v = fn()
        except Exception: v = None
        if v: return v
        time.sleep(step)
def totp(secret, t=None):
    k = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8)); c = struct.pack(">Q", int((t or time.time()) // 30))
    h = hmac.new(k, c, hashlib.sha1).digest(); o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)
base_env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUSNOC_")}
def start(name, port, extra, scheme="http"):
    env = dict(base_env, NEXUSNOC_ADDR=f"127.0.0.1:{port}", NEXUSNOC_DATA_DIR=os.path.join(WORK, name), NEXUSNOC_ALLOW_LOOPBACK="true",
               NEXUSNOC_ALLOW_CIDRS="127.0.0.1/32,::1/128", NEXUSNOC_ASN_LOOKUP="false", NEXUSNOC_PUBLIC_URL=f"{scheme}://127.0.0.1:{port}")
    env.update(extra)
    p = subprocess.Popen([BIN, "serve"], env=env, stdout=open(os.path.join(WORK, name + ".log"), "a"), stderr=subprocess.STDOUT); procs.append(p); return p
def raw(base, method, path, body=None, headers=None, opener=None):
    req = urllib.request.Request(base + path, method=method, data=None if body is None else json.dumps(body).encode(), headers={"Content-Type": "application/json", **(headers or {})})
    try: r = (opener or urllib.request.build_opener()).open(req, timeout=20); return r.status, r.read()
    except urllib.error.HTTPError as e: return e.code, e.read()
class Client:
    def __init__(self, base): self.base = base; self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())); self.csrf = ""
    def call(self, method, path, body=None):
        h = {"Origin": self.base}
        if self.csrf: h["X-CSRF-Token"] = self.csrf
        st, b = raw(self.base, method, path, body, h, self.op)
        try: j = json.loads(b) if b else None
        except ValueError: j = None
        return st, j
    def login(self, email, pw):
        st, j = self.call("POST", "/api/v1/auth/login", {"email": email, "password": pw}); self.csrf = (j or {}).get("csrf", ""); return st, j
try:
    P = free_port(); A = f"http://127.0.0.1:{P}"
    start("a", P, {})
    wait(lambda: raw(A, "GET", "/readyz")[0] == 200, 30, 0.2)
    pw = "Ext2-Owner-" + secrets.token_hex(6)
    a = Client(A); a.call("POST", "/api/v1/setup", {"organization": "Ext2", "name": "Admin", "email": "o@ext2.test", "password": pw}); a.login("o@ext2.test", pw)
    # setup is one-time
    st, j = raw(A, "POST", "/api/v1/setup", {"organization": "x", "name": "x", "email": "x@x.test", "password": "Another-pass-123"}, {"Origin": A})
    check("second setup refused", st in (403, 409, 400), (st, j))
    # weak password refused
    st, j = a.call("POST", "/api/v1/users", {"email": "weak@ext2.test", "name": "w", "role": "viewer", "password": "short"}); check("weak password refused", st == 400, (st, j))

    # RBAC: operator can write monitors but not users / channels secrets
    opw = "Oper-" + secrets.token_hex(8)
    a.call("POST", "/api/v1/users", {"email": "op@ext2.test", "name": "Op", "role": "operator", "password": opw})
    op = Client(A); op.login("op@ext2.test", opw)
    st, m = op.call("POST", "/api/v1/monitors", {"name": "op tcp", "kind": "tcp", "target": "127.0.0.1", "port": P, "interval_s": 5})
    check("operator can create monitor", st in (200, 201), (st, m))
    check("operator cannot create user", op.call("POST", "/api/v1/users", {"email": "z@ext2.test", "name": "z", "role": "viewer", "password": "Zzzzzzzz-12345"})[0] == 403)
    st, j = op.call("POST", "/api/v1/incidents/999999/ack"); check("operator ack unknown incident 404", st == 404, st)
    apw = "Audi-" + secrets.token_hex(8)
    a.call("POST", "/api/v1/users", {"email": "au@ext2.test", "name": "Au", "role": "auditor", "password": apw})
    au = Client(A); au.login("au@ext2.test", apw)
    check("auditor reads audit log", au.call("GET", "/api/v1/audit")[0] == 200)
    check("auditor cannot create monitor", au.call("POST", "/api/v1/monitors", {"name": "x", "kind": "tcp", "target": "127.0.0.1", "port": 1})[0] == 403)

    # IPv6 loopback ICMP + MTR (skipped when the host has no IPv6)
    HAVE_V6 = os.path.exists("/proc/net/if_inet6") or sys.platform == "darwin"
    st, m6 = a.call("POST", "/api/v1/monitors", {"name": "v6 ping", "kind": "icmp", "target": "::1", "interval_s": 2})
    check("create IPv6 ICMP monitor", st in (200, 201), m6)
    def ok6():
        st, j = a.call("GET", f"/api/v1/monitors/{m6['id']}/samples"); s = j if isinstance(j, list) else (j or {}).get("samples") or []
        return [x for x in s if x.get("ok")]
    if HAVE_V6: check("IPv6 ICMP measures", wait(ok6, 30), None)
    st, mt = a.call("POST", "/api/v1/mtr", {"name": "v6 path", "target": "::1", "interval_s": 5, "max_hops": 4})
    check("create IPv6 MTR", st in (200, 201), mt)
    def mtr6():
        st, j = a.call("GET", "/api/v1/mtr"); x = [e for e in j if e["target"]["id"] == mt["id"]]
        return x and x[0].get("dest_ttl", 0) > 0 and x[0]
    check("IPv6 literal MTR stored as IPv6", st in (200, 201) and mt.get("ipv6") is True, mt)
    if HAVE_V6:
        r = wait(mtr6, 40); check("IPv6 MTR reaches destination", r, a.call("GET", "/api/v1/mtr"))

    # SNMPv3 authPriv + SNMP rule (poll failure)
    SP = free_port(socket.SOCK_DGRAM); user, ap, pp = "e2ev3", secrets.token_hex(8), secrets.token_hex(8)
    d = os.path.join(WORK, "snmp"); os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "agent.conf"), "w").write(f"agentaddress udp:127.0.0.1:{SP}\nsysName v3-sw\ncreateUser {user} SHA-256 {ap} AES {pp}\nrouser {user} priv\n")
    procs.append(subprocess.Popen(["/usr/sbin/snmpd", "-f", "-Lo", "-C", "-c", os.path.join(d, "agent.conf"), "-p", os.path.join(d, "pid")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ, SNMP_PERSISTENT_DIR=d, SNMPCONFPATH=d, HOME=d, MIBS="")))
    time.sleep(1)
    st, dv = a.call("POST", "/api/v1/snmp/devices", {"name": "v3-sw", "address": "127.0.0.1", "port": SP, "interval_seconds": 15,
        "credential": {"version": "3", "username": user, "auth_password": ap, "privacy_password": pp}})
    check("enrol SNMPv3 authPriv device", st in (200, 201), (st, dv))
    def v3ok():
        st, j = a.call("GET", f"/api/v1/snmp/devices/{dv['id']}"); s = json.dumps(j)
        return "v3-sw" in s and '"interfaces"' in s and '"index"' in s and j
    dj = wait(v3ok, 45); check("SNMPv3 poll reads sysName and interfaces", dj, a.call("GET", f"/api/v1/snmp/devices/{dv['id']}"))
    check("SNMPv3 secrets never returned", dj and ap not in json.dumps(dj) and pp not in json.dumps(dj))
    st, dbad = a.call("POST", "/api/v1/snmp/devices", {"name": "dead", "address": "127.0.0.1", "port": free_port(socket.SOCK_DGRAM), "interval_seconds": 15,
        "timeout_seconds": 1, "retries": 0, "credential": {"version": "2c", "community": "nobody-here"}})
    st, rr = a.call("POST", "/api/v1/rules", {"name": "snmp poll", "metric": "snmp_poll_failed", "op": ">=", "threshold": 1, "window": 1, "for_count": 1,
        "severity": "warning", "cooldown_s": 0, "channel_ids": [], "enabled": True})
    check("create SNMP rule", st in (200, 201), (st, rr))
    def snmpinc():
        st, j = a.call("GET", "/api/v1/incidents"); items = j if isinstance(j, list) else []
        return [i for i in items if i.get("device_id") == dbad["id"] or i.get("snmp_device_id") == dbad["id"]]
    check("SNMP poll failure opens incident", wait(snmpinc, 60, 2), a.call("GET", "/api/v1/incidents"))
    check("healthy v3 device has no poll incident", not [i for i in (a.call("GET", "/api/v1/incidents")[1] or []) if i.get("device_id") == dv["id"]])

    # tenant SLA report
    now = int(time.time() * 1000)
    st, j = a.call("GET", f"/api/v1/reports/sla?from={now-3600_000}&to={now}")
    check("SLA report includes coverage", st == 200 and "coverage" in json.dumps(j).lower(), str(j)[:300])

    # MFA with recovery code, password change, session revoke
    st, j = a.call("POST", "/api/v1/auth/mfa/setup"); sec = j["secret"]
    st, j = a.call("POST", "/api/v1/auth/mfa/enable", {"code": totp(sec)}); codes = (j or {}).get("recovery_codes") or []
    check("MFA enable returns recovery codes", st == 200 and len(codes) >= 5, j)
    m = Client(A); m.login("o@ext2.test", pw)
    st, j = m.call("GET", "/api/v1/monitors"); check("MFA-pending session cannot read API", st in (401, 403), st)
    st, j = m.call("POST", "/api/v1/auth/mfa", {"code": codes[0]}); check("recovery code completes login", st == 200, (st, j))
    m.csrf = (j or {}).get("csrf") or m.csrf
    m2 = Client(A); m2.login("o@ext2.test", pw); st, j = m2.call("POST", "/api/v1/auth/mfa", {"code": codes[0]})
    check("recovery code is single use", st in (400, 401, 403), st)
    newpw = "Ext2-New-" + secrets.token_hex(6)
    st, j = m.call("POST", "/api/v1/auth/password", {"current": pw, "new": newpw}); check("change password", st in (200, 204), (st, j))
    st, j = m.call("DELETE", "/api/v1/auth/sessions"); check("revoke other sessions", st in (200, 204), (st, j))
    check("other session ended", a.call("GET", "/api/v1/monitors")[0] == 401)
    check("current session still works", m.call("GET", "/api/v1/monitors")[0] == 200)
    check("old password refused", Client(A).login("o@ext2.test", pw)[0] == 401)
    st, j = m.call("POST", "/api/v1/auth/mfa/disable", {"password": "wrong-" + newpw, "code": codes[1]}); check("MFA disable needs the password", st == 403, (st, j))
    st, j = m.call("POST", "/api/v1/auth/mfa/disable", {"password": newpw, "code": codes[2]}); check("disable MFA with password and recovery code", st == 204, (st, j))
    st, j = Client(A).login("o@ext2.test", newpw); check("login no longer asks for MFA", st == 200 and not (j or {}).get("mfa_pending"), j)

    # login lockout / rate limit
    codes_seen = [Client(A).login("au@ext2.test", "wrong-" + str(i))[0] for i in range(12)]
    check("repeated bad logins throttled", 429 in codes_seen or codes_seen[-1] != 401 or Client(A).login("au@ext2.test", apw)[0] != 200, codes_seen)

    # native hybrid post-quantum TLS (needs a dialer that can offer X25519MLKEM768 alone)
    if PQ:
        TP = free_port(); cert, key = os.path.join(WORK, "c.pem"), os.path.join(WORK, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", key, "-out", cert], check=True, capture_output=True)
        start("tls", TP, {"NEXUSNOC_TLS_CERT_FILE": cert, "NEXUSNOC_TLS_KEY_FILE": key}, "https")
        hy = wait(lambda: (lambda o: o if o.startswith("OK") else None)(subprocess.run([PQ, f"127.0.0.1:{TP}", "hybrid", cert], capture_output=True, text=True).stdout), 30, 0.5)
        check("hybrid X25519MLKEM768 handshake accepted", hy and "X25519MLKEM768" in hy, hy)
        cl = subprocess.run([PQ, f"127.0.0.1:{TP}", "x25519", cert], capture_output=True, text=True).stdout
        check("classical-only client refused", cl.startswith("ERR"), cl)
finally:
    for p in procs:
        if p.poll() is None:
            p.terminate()
            try: p.wait(15)
            except subprocess.TimeoutExpired: p.kill()
failed = [r for r in results if not r[1]]
print(f"\n{len(results) - len(failed)}/{len(results)} passed"); sys.exit(1 if failed else 0)
