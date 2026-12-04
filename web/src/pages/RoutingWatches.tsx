import { useState, type FormEvent } from "react";
import { post, del } from "../lib/api";
import { useGet } from "../lib/hooks";
import { useSession } from "../lib/session";
import { dateTime } from "../lib/format";
import { Async, Card, Empty, Field } from "../components/ui";
import { Table } from "../components/Table";

type Watch = {id:number;kind:string;prefix:string;collector:number;expected_asn:number;status:string;attempted_ms:number;observed_ms:number;evidence:{source?:string;scope?:string;example?:string;values?:Record<string,number>;origins?:number[]}};
const labels:Record<string,string>={prefix:"RIB snapshot",events:"Updates in the last hour",rpki:"RPKI validation"};
export function RoutingWatches(){
 const watches=useGet<Watch[]>("/api/v1/routing/watches",15000), session=useSession();
 const [kind,setKind]=useState("prefix"),[error,setError]=useState(""),[busy,setBusy]=useState(false);
 async function save(e:FormEvent<HTMLFormElement>){
  e.preventDefault();const form=e.currentTarget,f=new FormData(form);setBusy(true);setError("");
  try{await post("/api/v1/routing/watches",{kind,prefix:String(f.get("prefix")).trim(),collector:Number(f.get("collector")||0),expected_asn:Number(f.get("asn")||0)});form.reset();setKind("prefix");watches.reload()}
  catch(e){setError((e as Error).message)}finally{setBusy(false)}
 }
 async function remove(w:Watch){if(!window.confirm("Stop observing "+w.prefix+" for this source?"))return;setBusy(true);setError("");try{await del("/api/v1/routing/watches/"+w.id);watches.reload()}catch(e){setError((e as Error).message)}finally{setBusy(false)}}
 const write=session.can("alerts:write");
 return <Card title="Scheduled routing watches"><p>Each watch checks RIPEstat hourly. Alert rules evaluate fresh observations from the selected collector or validator.</p>
 {write && <form className="form two" onSubmit={save}>
 <Field label="Watched public prefix"><input name="prefix" required maxLength={50} placeholder="IPv4 or IPv6 prefix"/></Field>
 <Field label="Observation source"><select value={kind} onChange={e=>setKind(e.target.value)}>{Object.entries(labels).map(([v,l])=><option key={v} value={v}>{l}</option>)}</select></Field>
 {kind!=="rpki" && <Field label="RIS collector number"><input type="number" name="collector" min={0} max={99} defaultValue={0} required/></Field>}
 {kind!=="events" && <Field label={kind==="rpki"?"Origin ASN to validate":"Expected origin ASN (optional)"}><input type="number" name="asn" min={1} max={4294967295} required={kind==="rpki"}/></Field>}
 <button className="btn" disabled={busy}>Add routing watch</button></form>}
 {error && <p role="alert">{error}</p>}
 <Async q={watches}>{rows=>rows.length ? <Table label="Scheduled routing watches"><thead><tr><th>Prefix and source</th><th>Last attempt</th><th>Latest evidence</th>{write && <th>Action</th>}</tr></thead>
 <tbody>{rows.map(w=><tr key={w.id}><td>{w.prefix}<div className="sub">{labels[w.kind]} · {w.kind==="rpki"?"AS"+w.expected_asn:"RRC"+String(w.collector).padStart(2,"0")}</div></td>
 <td>{w.status}<div className="sub">{w.attempted_ms?dateTime(w.attempted_ms):"Awaiting poll"}</div></td>
 <td>{w.observed_ms ? <details><summary>{dateTime(w.observed_ms)}</summary><p>{w.evidence.source} · {w.evidence.scope}</p>
 {Object.entries(w.evidence.values??{}).map(([k,v])=><div key={k}>{k.replace(/^bgp_/,"").replaceAll("_"," ")} · {v}</div>)}
 {w.evidence.origins?.length ? <p>Observed origins · {w.evidence.origins.join(", ")}</p>:null}{w.evidence.example}</details>:"Unavailable"}</td>
 {write && <td><button className="btn sm" disabled={busy} onClick={()=>remove(w)}>Remove</button></td>}</tr>)}</tbody></Table> : <Empty title="No scheduled watches"/>}</Async>
 </Card>
}
