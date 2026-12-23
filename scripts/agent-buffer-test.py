#!/usr/bin/env python3
"""Probe agent offline buffering: results measured while the server is down arrive later with their own timestamps.

Usage, from the repository root: python3 scripts/agent-buffer-test.py bin/noctower /tmp/work
Linux only. The agent checks a TCP listener on this host's own first non-loopback address (hostname -I)."""
import http.cookiejar, http.server, json, os, socket, subprocess, sys, threading, time, urllib.error, urllib.request, secrets
BIN, WORK = os.path.abspath(sys.argv[1]), sys.argv[2]; os.makedirs(WORK, exist_ok=True); procs = []; results = []
def check(n, ok, d=""): results.append(ok); print(("PASS " if ok else "FAIL ") + n + ("" if ok else "  -> " + str(d)[:300]), flush=True)
def wait(fn, t=60, s=1.0):
    e = time.time() + t
    while time.time() < e:
        try: v = fn()
        except Exception: v = None
        if v: return v
        time.sleep(s)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
OWN = subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()[0]
srv = http.server.ThreadingHTTPServer((OWN, 0), H); OP = srv.server_address[1]; threading.Thread(target=srv.serve_forever, daemon=True).start()
s = socket.socket(); s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]; s.close(); B = f"http://127.0.0.1:{PORT}"
env0 = {k: v for k, v in os.environ.items() if not k.startswith("NOCTOWER_")}
def server():
    p = subprocess.Popen([BIN, "serve"], env=dict(env0, NOCTOWER_ADDR=f"127.0.0.1:{PORT}", NOCTOWER_DATA_DIR=os.path.join(WORK, "d"), NOCTOWER_PUBLIC_URL=B),
        stdout=open(os.path.join(WORK, "s.log"), "a"), stderr=subprocess.STDOUT); procs.append(p)
    wait(lambda: urllib.request.urlopen(B + "/readyz", timeout=2).status == 200, 30, 0.2); return p
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())); csrf = [""]
def call(m, p, b=None):
    h = {"Content-Type": "application/json", "Origin": B, "X-CSRF-Token": csrf[0]}
    try: r = op.open(urllib.request.Request(B + p, method=m, data=None if b is None else json.dumps(b).encode(), headers=h), timeout=10); return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e: return e.code, e.read()
try:
    sp = server(); pw = "Buf-" + secrets.token_hex(8)
    call("POST", "/api/v1/setup", {"organization": "Buf", "name": "A", "email": "a@buf.test", "password": pw})
    st, j = call("POST", "/api/v1/auth/login", {"email": "a@buf.test", "password": pw}); csrf[0] = j["csrf"]
    st, ag = call("POST", "/api/v1/agents", {"name": "buf"})
    procs.append(subprocess.Popen([BIN, "agent"], env=dict(env0, NOCTOWER_AGENT_SERVER=B, NOCTOWER_AGENT_TOKEN=ag["enroll_token"],
        NOCTOWER_AGENT_STATE=os.path.join(WORK, "st"), NOCTOWER_ALLOW_CIDRS=OWN + "/32"), stdout=open(os.path.join(WORK, "agent.log"), "a"), stderr=subprocess.STDOUT))
    st, m = call("POST", "/api/v1/monitors", {"name": "buffered", "kind": "tcp", "target": OWN, "port": OP, "interval_s": 2, "agent_id": ag["agent"]["id"]})
    def samples():
        st, j = call("GET", f"/api/v1/monitors/{m['id']}/samples?limit=500"); return j if isinstance(j, list) else (j or {}).get("samples") or []
    check("agent results arrive", wait(lambda: len(samples()) >= 2, 60))
    sp.terminate(); sp.wait(20); down_at = int(time.time() * 1000); time.sleep(20); up_at = int(time.time() * 1000)
    check("agent buffered to disk while server down", os.path.exists(os.path.join(WORK, "st", "buffer.jsonl")) and os.path.getsize(os.path.join(WORK, "st", "buffer.jsonl")) > 0,
          os.listdir(os.path.join(WORK, "st")))
    sp = server(); st, j = call("POST", "/api/v1/auth/login", {"email": "a@buf.test", "password": pw}); csrf[0] = j["csrf"]
    def gapfilled():
        ts = [x.get("ts") or x.get("time") or x.get("t") for x in samples()]
        return [t for t in ts if t and down_at + 2000 < t < up_at - 2000]
    got = wait(gapfilled, 60, 2)
    check("buffered results sent with original timestamps after reconnect", got and len(got) >= 5, (len(got or []), samples()[:2]))
    ts = [x.get("ts") or x.get("time") or x.get("t") for x in samples()]
    check("no duplicate timestamps", len(ts) == len(set(ts)), len(ts) - len(set(ts)))
finally:
    for p in procs:
        if p.poll() is None: p.terminate(); p.wait(15)
print(f"{sum(results)}/{len(results)} passed"); sys.exit(0 if all(results) else 1)
