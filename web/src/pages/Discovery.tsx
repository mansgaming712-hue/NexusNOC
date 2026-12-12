import { useState, type FormEvent } from "react";
import { post } from "../lib/api";
import { dateTime } from "../lib/format";
import { Card, Empty, Field } from "../components/ui";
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
