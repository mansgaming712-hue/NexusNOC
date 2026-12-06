"""Run loopback MTR, SNMP and API traffic with an opt-in public RIPE watch.

Usage: python3 scripts/mixed-observability.py /path/to/nexusnoc /path/to/snmpd
Linux requires CAP_NET_RAW on the tested binary. The demo target is 127.0.0.1.
"""
import concurrent.futures
import contextlib
import http.cookiejar
import json
import math
import os
from pathlib import Path
import platform
import secrets
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request


def port(socktype):
    with socket.socket(socket.AF_INET, socktype) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run(root, stack):
    binary, agent_binary = sys.argv[1:3]
    addr = "127.0.0.1:" + str(port(socket.SOCK_STREAM))
    base = "http://" + addr
    udp = port(socket.SOCK_DGRAM)
    password, community, token = [secrets.token_urlsafe(24) for _ in range(3)]
    env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUSNOC_")}

    def start(args, settings):
        proc = subprocess.Popen(args, env={**env, **settings},
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        def stop():
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        stack.callback(stop)
        return proc

    config = root / "agent.conf"
    config.write_text(f"agentaddress udp:127.0.0.1:{udp}\nsysName mixed-loopback\n"
                      f"rocommunity {community} 127.0.0.1\n")
    config.chmod(0o600)
    start([agent_binary, "-f", "-Lo", "-C", "-c", str(config), "-p", str(root / "pid")],
          {"SNMP_PERSISTENT_DIR": str(root), "SNMPCONFPATH": str(root), "MIBS": ""})
    server = start([binary, "serve"], {"NEXUSNOC_ADDR": addr, "NEXUSNOC_DATA_DIR": str(root / "db"),
                   "NEXUSNOC_DEMO": "true", "NEXUSNOC_DEMO_PASSWORD": password,
                   "NEXUSNOC_ALLOW_CIDRS": "127.0.0.1/32,::1/128", "NEXUSNOC_ASN_LOOKUP": "false",
                   "NEXUSNOC_METRICS_TOKEN": token, "NEXUSNOC_PUBLIC_URL": base})

    jar = http.cookiejar.CookieJar()
    client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    headers = {"Origin": base, "Content-Type": "application/json"}
    def api(path, body=None):
        data = None if body is None else json.dumps(body).encode()
        with client.open(urllib.request.Request(base + path, data=data, headers=headers), timeout=10) as r:
            return json.load(r)
    def metrics():
        req = urllib.request.Request(base + "/metrics", headers={"Authorization": "Bearer " + token})
        with urllib.request.urlopen(req, timeout=5) as r:
            return {p[0]: float(p[1]) for line in r.read().decode().splitlines()
                    if line.startswith("nexusnoc_") and len(p := line.split()) == 2}
    for _ in range(100):
        try:
            api("/readyz")
            break
        except OSError:
            time.sleep(.15)
    auth = api("/api/v1/auth/login", {"email":"demo@nexusnoc.local","password":password})
    headers["X-CSRF-Token"] = auth["csrf"]
    dev = api("/api/v1/snmp/devices", {"name":"Mixed loopback","address":"127.0.0.1","port":udp,
              "interval_seconds":15,"credential":{"version":"2c","community":community}})
    wp = "/api/v1/routing/watches"
    api(wp, {"prefix":"193.0.0.0/21","kind":"rpki","expected_asn":3333})
    before = metrics()
    started = time.monotonic()
    end = started + 75
    def read(path):
        latencies, errors = [], 0
        while time.monotonic() < end:
            t = time.monotonic()
            try:
                api(path)
                latencies.append(1000 * (time.monotonic() - t))
            except OSError:
                errors += 1
            time.sleep(.3)
        return latencies, errors

    paths = ["/api/v1/mtr", "/api/v1/monitors", "/api/v1/snmp/devices/"+str(dev["id"]),
             wp, "/api/v1/topology"]
    memory, cpu = [], []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(paths)) as pool:
        readers = [pool.submit(read, path) for path in paths]
        while time.monotonic() < end:
            usage = subprocess.check_output(["ps","-p",str(server.pid),"-o","rss=","-o","%cpu="],text=True).split()
            memory.append(int(usage[0]))
            cpu.append(float(usage[1]))
            time.sleep(1)
        samples = [reader.result() for reader in readers]
    after = metrics()
    counts = {k: after[k]-v for k,v in before.items() if k.endswith("_total") and k in after}
    latencies = sorted(ms for values,_ in samples for ms in values)
    errors = sum(n for _,n in samples)
    mtr = api(paths[0])
    watches = api(wp)
    report = {"platform":platform.platform(), "logical_cpus":os.cpu_count(), "window_seconds":75,
              "elapsed_seconds":round(time.monotonic()-started,2), "readers":len(paths),
              "reads":len(latencies), "read_errors":errors,
              "api_p95_ms":round(latencies[math.ceil(len(latencies)*.95)-1],3) if latencies else None,
              "peak_rss_kib":max(memory), "mean_sampled_cpu_pct":round(statistics.mean(cpu),2),
              "scheduler_max_delay_s":after.get("nexusnoc_scheduler_delay_seconds_max"),
              "mtr":[{k:x.get(k) for k in ("state","rounds","dest_ttl","error")} for x in mtr],
              "public_watch":[{k:x.get(k) for k in ("status","attempted_ms","observed_ms","evidence")} for x in watches],
              "counter_deltas":counts}
    print(json.dumps(report,indent=2),flush=True)
    assert latencies and errors == 0
    assert any(m.get("state")=="running" and (m.get("dest_ttl") or 0)>0 for m in mtr)
    assert counts["nexusnoc_snmp_interface_samples_total"] > 0
    assert counts["nexusnoc_write_dropped_total"] == 0 and counts["nexusnoc_write_failures_total"] == 0
    assert watches and watches[0]["attempted_ms"] > 0


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="nexusnoc-mixed-") as tmp, contextlib.ExitStack() as stack:
        run(Path(tmp), stack)
