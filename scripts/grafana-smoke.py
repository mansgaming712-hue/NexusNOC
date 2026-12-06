#!/usr/bin/env python3
"""Import the shipped dashboard into Grafana and query a real, authenticated local scrape."""
import argparse
import base64
import contextlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def api(url, body=None, authorization=None):
    headers = {"Content-Type": "application/json"}
    if authorization:
        headers["Authorization"] = authorization
    req = urllib.request.Request(url, None if body is None else json.dumps(body).encode(), headers)
    try:
        with HTTP.open(req, timeout=10) as res:
            return json.load(res)
    except urllib.error.HTTPError as err:
        raise RuntimeError(f"{req.get_method()} {err.code} {url}: {err.read(300).decode(errors='replace')}") from err


def wait_for(check, processes, timeout=75):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(p.poll() is not None for p in processes):
            raise RuntimeError("a test process exited before readiness")
        try:
            if check():
                return
        except (OSError, ValueError, RuntimeError):
            pass
        time.sleep(0.3)
    raise RuntimeError("readiness deadline exceeded")


def run(args, tmp):
    # Select distinct loopback ports without consulting a user's service configuration.
    with contextlib.ExitStack() as ports:
        sockets = [ports.enter_context(socket.socket()) for _ in range(3)]
        for s in sockets:
            s.bind(("127.0.0.1", 0))
        noc_addr, prom_addr, gf_addr = ["127.0.0.1:" + str(s.getsockname()[1]) for s in sockets]
    token, password = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    auth = "Basic " + base64.b64encode(("admin:" + password).encode()).decode()
    gf_url, prom_url = "http://" + gf_addr, "http://" + prom_addr
    metrics_key = tmp / "metrics-token"
    metrics_key.write_text(token)
    metrics_key.chmod(0o600)
    prom_cfg = tmp / "prometheus.yml"
    prom_cfg.write_text(f"""global:
  scrape_interval: 1s
scrape_configs:
- job_name: nexusnoc
  authorization:
    credentials_file: {metrics_key}
  static_configs:
  - targets: ['{noc_addr}']
""")
    env = {k:v for k,v in os.environ.items() if not k.startswith(("NEXUSNOC_", "GF_"))}
    processes = []
    with contextlib.ExitStack() as stack:
        def start(command, settings, name):
            log = stack.enter_context((tmp / (name + ".log")).open("w+"))
            proc = subprocess.Popen(command, env={**env, **settings}, stdout=log, stderr=subprocess.STDOUT)
            processes.append(proc)
            def stop():
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
            stack.callback(stop)
        start([args.binary, "serve"], {
            "NEXUSNOC_ADDR": noc_addr, "NEXUSNOC_PUBLIC_URL": "http://" + noc_addr,
            "NEXUSNOC_DATA_DIR": str(tmp / "noc"), "NEXUSNOC_METRICS_TOKEN_FILE": str(metrics_key),
            "NEXUSNOC_DEMO": "true", "NEXUSNOC_DEMO_PASSWORD": secrets.token_urlsafe(32),
            "NEXUSNOC_ASN_LOOKUP": "false"}, "nexusnoc")
        start([args.prometheus, "--config.file="+str(prom_cfg), "--storage.tsdb.path="+str(tmp/"prom"),
               "--web.listen-address="+prom_addr], {}, "prometheus")
        start([str(args.grafana_home / "bin/grafana"), "server", "--homepath", str(args.grafana_home)], {
            "GF_SERVER_HTTP_ADDR": "127.0.0.1", "GF_SERVER_HTTP_PORT": gf_addr.split(":")[1],
            "GF_PATHS_DATA": str(tmp/"grafana"), "GF_SECURITY_ADMIN_PASSWORD": password,
            "GF_ANALYTICS_REPORTING_ENABLED": "false", "GF_ANALYTICS_CHECK_FOR_UPDATES": "false",
            "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES": "false", "GF_PLUGINS_PREINSTALL_DISABLED": "true",
            "GF_AUTH_ANONYMOUS_ENABLED": "true", "GF_AUTH_ANONYMOUS_ORG_ROLE": "Viewer"}, "grafana")

        def scraped():
            query = urllib.parse.urlencode({"query":'up{job="nexusnoc"}'})
            result = api(prom_url + "/api/v1/query?" + query)["data"]["result"]
            return len(result) == 1 and result[0]["value"][1] == "1"
        wait_for(scraped, processes)
        wait_for(lambda: api(gf_url+"/api/health").get("database") == "ok", processes)
        uid="nexusnoc-smoke"
        api(gf_url+"/api/datasources", {"name":"NexusNOC smoke","uid":uid,"type":"prometheus",
            "access":"proxy","url":prom_url,"jsonData":{"timeInterval":"1s"}}, auth)
        dashboard=json.loads((ROOT/"deploy/grafana/nexusnoc.json").read_text())
        imported=api(gf_url+"/api/dashboards/import", {"dashboard":dashboard,"overwrite":False,
            "inputs":[{"name":"DS_PROMETHEUS","type":"datasource","pluginId":"prometheus","value":uid}]},auth)
        saved=api(gf_url+"/api/dashboards/uid/"+dashboard["uid"],authorization=auth)["dashboard"]
        for panel in saved["panels"]:
            target=panel["targets"][0]
            if target["datasource"]["uid"] != uid:
                raise RuntimeError("dashboard datasource import failed")
            # Exercise the query through Grafana's datasource proxy with a real 1m range.
            query=urllib.parse.urlencode({"query":target["expr"].replace("$__rate_interval","1m")})
            endpoint=gf_url+"/api/datasources/proxy/uid/"+uid+"/api/v1/query?"+query
            wait_for(lambda: bool(api(endpoint,authorization=auth)["data"]["result"]),processes,30)
            print("PASS",panel["title"])
        if args.screenshot:
            count_url=prom_url+"/api/v1/query?"+urllib.parse.urlencode({"query":'count_over_time(nexusnoc_probes_total{job="nexusnoc"}[1m]) >= 30'})
            wait_for(lambda: bool(api(count_url)["data"]["result"]),processes,55)
            target_url=gf_url+imported["importedUrl"]+"?from=now-1m&to=now&kiosk"
            # Playwright is already pinned for the browser suite. The guest is a local viewer.
            js="""const {chromium}=require('playwright'); (async()=>{
                const browser=await chromium.launch({executablePath:process.env.NEXUSNOC_E2E_CHROMIUM||undefined});
                try{const page=await browser.newPage({viewport:{width:1440,height:1200}});
                await page.goto(process.argv[1]);await page.getByText('Probe attempts per second',{exact:true}).first().waitFor();
                await page.waitForFunction(()=>document.querySelectorAll('.uplot canvas').length>=8 && document.body.innerText.includes('nexusnoc · 127.0.0.1'));await page.screenshot({path:process.argv[2],fullPage:true});
                }finally{await browser.close()}})().catch(err=>{console.error(err.message);process.exitCode=1});"""
            subprocess.run(["node","-e",js,target_url,str(args.screenshot.resolve())],cwd=ROOT/"web",check=True,timeout=60)
        print("Imported", saved["uid"], "with", len(saved["panels"]), "queryable panels")


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary",required=True,type=Path)
    parser.add_argument("--prometheus",required=True,type=Path)
    parser.add_argument("--grafana-home",required=True,type=Path)
    parser.add_argument("--screenshot",type=Path)
    args=parser.parse_args()
    args.binary,args.prometheus,args.grafana_home=(p.resolve() for p in (args.binary,args.prometheus,args.grafana_home))
    with tempfile.TemporaryDirectory(prefix="nexusnoc-grafana-") as directory:
        run(args,Path(directory))
