import { useCallback, useEffect, useState, type FormEvent } from "react";
import { del, get, post } from "../lib/api";
import { dateTime } from "../lib/format";
import { Card, Empty, Field, Pill } from "../components/ui";
import { Table } from "../components/Table";
import { t } from "../lib/i18n";

type Source={kind:"icmp"|"snmp"|"ip_mib";id:number;name:string;if_index?:number;observed_ms:number};
type Result={cidr:string;total:number;truncated:boolean;items:{address:string;sources:Source[]}[]};
export function Discovery(){
 const [result,setResult]=useState<Result>(),[busy,setBusy]=useState(false),[error,setError]=useState(""),[offset,setOffset]=useState(0);
 async function discover(cidr:string,start:number){
  setBusy(true);setError("");
  try{setResult(await post<Result>("/api/v1/inventory/discovery",{cidr,offset:start}));setOffset(start)}
  catch(e){setResult(undefined);setError((e as Error).message)}finally{setBusy(false)}
 }
 function submit(e:FormEvent<HTMLFormElement>){e.preventDefault();void discover(String(new FormData(e.currentTarget).get("cidr")).trim(),0)}
 return <Card title={t("Discover observed addresses")}><form onSubmit={submit} className="form two"><Field label={t("Authorized CIDR")} help={t("Match retained ICMP replies and SNMP observations against the current tenant scope.")}><input name="cidr" required maxLength={50} placeholder={t("IPv4 or IPv6 network")}/></Field><button className="btn" disabled={busy}>{t("Find observed addresses")}</button></form>
 {error && <p role="alert">{error}</p>}
 {result && <><p>{t("{n} observed addresses in {cidr}",{n:result.total,cidr:result.cidr})}{result.truncated?" · "+t("Collection limit reached"):""}</p>
 {result.items.length ? <Table label={t("Discovered addresses")}><thead><tr><th>{t("Address")}</th><th>{t("Supporting observations")}</th></tr></thead><tbody>{result.items.map(a=><tr key={a.address}><td>{a.address}</td><td>{a.sources.map(s=><div key={[s.kind,s.id,s.if_index].join("/")}><a href={"#/"+(s.kind==="icmp"?"monitors":"snmp")+"/"+s.id+(s.if_index?"/interfaces/"+s.if_index:"")}>{s.name}</a> · {s.kind==="ip_mib"?"IP-MIB":s.kind.toUpperCase()} · {dateTime(s.observed_ms)}</div>)}</td></tr>)}</tbody></Table> : <Empty title={t("No matching observations")}/>}
 <div className="row"><button className="btn sm" disabled={busy||offset===0} onClick={()=>discover(result.cidr,offset-50)}>{t("Previous")}</button><button className="btn sm" disabled={busy||offset+50>=result.total} onClick={()=>discover(result.cidr,offset+50)}>{t("Next")}</button></div></>}
 </Card>
}

type Scan={id:number;cidr:string;ports:number[];status:"running"|"done"|"cancelled"|"interrupted"|"failed";total:number;probed:number;skipped:number;found:number;started_ms:number;finished_ms:number};
type Hit={address:string;icmp_rtt_us:number|null;open_ports:number[];refused:boolean;monitored:boolean};
const SCAN_STATUS:Record<Scan["status"],string>={running:"Running",done:"Finished",cancelled:"Cancelled",interrupted:"Interrupted",failed:"Failed"};
export function ActiveScan(){
 const [scans,setScans]=useState<Scan[]>([]),[open,setOpen]=useState<{scan:Scan;hits:Hit[]}>(),[error,setError]=useState(""),[busy,setBusy]=useState(false),[added,setAdded]=useState<Record<string,boolean>>({});
 const load=useCallback(async(id?:number)=>{
  try{const list=await get<Scan[]>("/api/v1/inventory/scans");setScans(list);const pick=id??list[0]?.id;if(pick)setOpen(await get<{scan:Scan;hits:Hit[]}>("/api/v1/inventory/scans/"+pick))}
  catch(e){setError((e as Error).message)}
 },[]);
 useEffect(()=>{void load()},[load]);
 const running=open?.scan.status==="running";
 useEffect(()=>{if(!running||!open)return;const id=setInterval(()=>void load(open.scan.id),2000);return()=>clearInterval(id)},[running,open,load]);
 async function start(e:FormEvent<HTMLFormElement>){
  e.preventDefault();const f=new FormData(e.currentTarget);setBusy(true);setError("");
  const ports=String(f.get("ports")||"").split(/[\s,]+/).filter(Boolean).map(Number);
  try{const sc=await post<Scan>("/api/v1/inventory/scans",{cidr:String(f.get("cidr")).trim(),ports});await load(sc.id)}
  catch(err){setError((err as Error).message)}finally{setBusy(false)}
 }
 async function addCheck(address:string){
  setError("");
  try{await post("/api/v1/monitors",{name:address,kind:"icmp",target:address,interval_s:60,timeout_ms:2000});setAdded(a=>({...a,[address]:true}))}
  catch(err){setError((err as Error).message)}
 }
 return <Card title={t("Scan an authorized range")}><form onSubmit={start} className="form two">
  <Field label={t("Range to scan")} help={t("Sends one ping and a TCP handshake per port to each address in the tenant's authorized ranges, 20 addresses a second, at most 1,024 addresses.")}><input name="cidr" required maxLength={50} placeholder={t("IPv4 or IPv6 network")}/></Field>
  <Field label={t("TCP ports")} help={t("Up to 8, separated by commas. Default 22, 80, 443.")}><input name="ports" maxLength={60} placeholder="22, 80, 443"/></Field>
  <button className="btn" disabled={busy||running}>{t("Start scan")}</button></form>
 {error && <p role="alert">{error}</p>}
 {scans.length>0 && <div className="row">{scans.slice(0,6).map(s=><button key={s.id} className={"btn sm"+(open?.scan.id===s.id?" primary":"")} onClick={()=>void load(s.id)}>{s.cidr} · {dateTime(s.started_ms)}</button>)}</div>}
 {open && <>
  <p>{t(SCAN_STATUS[open.scan.status])} · {t("{probed} of {total} probed, {found} responding",{probed:open.scan.probed,total:open.scan.total-open.scan.skipped,found:open.scan.found})}{open.scan.skipped?" · "+t("{n} outside the authorized ranges skipped",{n:open.scan.skipped}):""}
  {running && <> <button className="btn sm" onClick={async()=>{try{await del("/api/v1/inventory/scans/"+open.scan.id);await load(open.scan.id)}catch(e){setError((e as Error).message)}}}>{t("Stop scan")}</button></>}</p>
  {open.hits.length ? <Table label={t("Responding addresses")}><thead><tr><th>{t("Address")}</th><th>{t("Ping")}</th><th>{t("Open ports")}</th><th></th></tr></thead><tbody>{open.hits.map(h=><tr key={h.address}><td>{h.address}</td><td>{h.icmp_rtt_us==null?t("No reply"):(h.icmp_rtt_us/1000).toFixed(1)+" ms"}</td><td>{h.open_ports.length?h.open_ports.join(", "):h.refused?t("Closed (host answered)"):"—"}</td>
   <td>{h.monitored||added[h.address]?<Pill status="up">{t("Monitored")}</Pill>:<button className="btn sm" onClick={()=>void addCheck(h.address)}>{t("Add ping check")}</button>}</td></tr>)}</tbody></Table> : <Empty title={running?t("Scanning…"):t("No responding addresses")}/>}
 </>}
 </Card>
}

interface ScanSchedule{id:number;cidr:string;ports:number[];interval_hours:number;enabled:boolean;last_run_ms:number;next_run_ms:number;last_error:string}
export function ScheduledScans(){
 const [items,setItems]=useState<ScanSchedule[]>([]),[err,setErr]=useState("");
 const load=useCallback(async()=>{try{setItems(await get<ScanSchedule[]>("/api/v1/inventory/scan-schedules"))}catch(e){setErr((e as Error).message)}},[]);
 useEffect(()=>{void load()},[load]);
 async function add(e:FormEvent<HTMLFormElement>){
  e.preventDefault();setErr("");
  const f=new FormData(e.currentTarget);
  const ports=String(f.get("ports")||"").split(/[\s,]+/).filter(Boolean).map(Number);
  try{await post("/api/v1/inventory/scan-schedules",{cidr:String(f.get("cidr")).trim(),ports,interval_hours:Number(f.get("interval_hours")||24)});e.currentTarget.reset();await load()}
  catch(x){setErr((x as Error).message)}
 }
 return <Card title="Scheduled rescans">
  <form onSubmit={add} className="form two">
   <Field label="Scheduled CIDR"><input name="cidr" required maxLength={50} placeholder="192.0.2.0/24"/></Field>
   <Field label="Every (hours)"><input name="interval_hours" type="number" min={1} max={720} defaultValue={24}/></Field>
   <Field label="Scheduled TCP ports"><input name="ports" maxLength={60} placeholder="22, 80, 443"/></Field>
   <button className="btn">Add schedule</button>
  </form>
  {err && <p role="alert">{err}</p>}
  {items.length ? <Table label="Scheduled discovery rescans"><thead><tr><th>CIDR</th><th>Interval</th><th>Next run</th><th>Status</th><th/></tr></thead><tbody>
   {items.map(s=><tr key={s.id}><td className="mono">{s.cidr}</td><td>{s.interval_hours}h</td><td className="small">{s.next_run_ms?dateTime(s.next_run_ms):"—"}</td><td className="small">{s.last_error?<span className="bad">{s.last_error}</span>:s.enabled?"Active":"Paused"}</td>
   <td><button className="btn sm danger" onClick={async()=>{await del("/api/v1/inventory/scan-schedules/"+s.id);await load()}}>Delete</button></td></tr>)}
  </tbody></Table> : <Empty title="No scheduled rescans">Only ranges authorized by the tenant destination policy are scanned.</Empty>}
 </Card>
}
