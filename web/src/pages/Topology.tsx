import { useRef, useState } from "react";
import { useGet } from "../lib/hooks";
import { dateTime, pct } from "../lib/format";
import { Async, Card, Empty, PageHead } from "../components/ui";
import { Discovery } from "./Discovery";
import { useSession } from "../lib/session";
import { Table } from "../components/Table";

interface Neighbor { local_port: number; chassis_type: number; chassis_id_hex: string; port_type: number; port_id_hex: string; system_name?: string }
interface CDP {if_index:number;device_id:string;remote_port:string;platform?:string;interface?:string;oper_status?:number;in_pct:number|null;out_pct:number|null}
interface Device {active_incidents:number;cdp_neighbors:CDP[]|null; id: number; name: string; address: string; poll_state: string; observed_ms: number; neighbors: Neighbor[] | null }
interface Item { kind: "snmp" | "monitor" | "mtr"; id: number; name: string; target: string }
const paths = {snmp:"snmp", monitor:"monitors", mtr:"mtr"};

function Pager({page, set, full}: {page:number; set:(p:number)=>void; full:boolean}) {
 return <div className="row"><button className="btn sm" disabled={!page} onClick={()=>set(page-1)}>Previous</button>
 <span>Page {page+1}</span><button className="btn sm" disabled={!full} onClick={()=>set(page+1)}>Next</button></div>;
}

function NeighborMap({device}: {device:Device}) {
 const [zoom,setZoom]=useState(100);
 const pan=useRef<{x:number;y:number;left:number;top:number}|null>(null);
 const hasLinks=Boolean(device.neighbors?.length || device.cdp_neighbors?.length);
 return <details className="topology-device"><summary><strong>{device.name}</strong> · {device.address} · {device.poll_state}{device.active_incidents>0 && " · "+device.active_incidents+" active incidents"}</summary>
 <p>{device.observed_ms ? "Last successful poll " + dateTime(device.observed_ms) : "Awaiting first measurement"}</p>
 {hasLinks ? <>
 <label className="row">Map zoom <input type="range" min={75} max={175} step={25} value={zoom} onChange={e=>setZoom(Number(e.target.value))}/> {zoom}%</label>
 <div className="neighbor-viewport" role="region" aria-label={"Neighbor map for "+device.name} tabIndex={0}
 onPointerDown={e=>{if(e.pointerType!=="mouse" || e.button!==0 || (e.target as HTMLElement).closest("a"))return;const el=e.currentTarget;pan.current={x:e.clientX,y:e.clientY,left:el.scrollLeft,top:el.scrollTop};el.setPointerCapture(e.pointerId)}}
 onPointerMove={e=>{const pos=pan.current;if(pos){e.currentTarget.scrollLeft=pos.left+pos.x-e.clientX;e.currentTarget.scrollTop=pos.top+pos.y-e.clientY}}}
 onLostPointerCapture={()=>{pan.current=null}}>
 <div className="neighbor-map" style={{zoom:zoom/100}}>
 <div className="neighbor-root"><strong>{device.name}</strong><div>{device.address}</div></div>
 <ul aria-label="Reported neighbor links">{device.neighbors?.map((n,i)=>
 <li key={"lldp-"+i}><span>LLDP · local port {n.local_port}</span><strong>{n.system_name || "Unnamed neighbor"}</strong>
 <div className="sub">Chassis ID (type {n.chassis_type}, hex) {n.chassis_id_hex} · Port ID (type {n.port_type}, hex) {n.port_id_hex}</div></li>)}
 {device.cdp_neighbors?.map((n,i)=><li key={"cdp-"+i}><a href={"#/snmp/"+device.id+"/interfaces/"+n.if_index}>CDP · {n.interface || "ifIndex "+n.if_index}</a>
 <strong>{n.device_id}</strong><div>{n.remote_port} · {n.platform || "Platform unavailable"}</div>
 <div className="sub">Local interface {n.oper_status===1?"up":n.oper_status===2?"down":n.oper_status??"unavailable"} · In {pct(n.in_pct)} · Out {pct(n.out_pct)}</div></li>)}</ul>
 </div></div></> : <p>No neighbor observations available from this poll.</p>}
 <a href={"#/snmp/"+device.id}>Open device interfaces</a></details>;
}

export function TopologyPage() {
 const session=useSession();
 const [inv,setInv]=useState(0),[map,setMap]=useState(0);
 const [query,setQuery]=useState(""),[draft,setDraft]=useState("");
 const inventory=useGet<Item[]>("/api/v1/inventory?limit=25&offset="+(inv*25));
 const topology=useGet<Device[]>("/api/v1/topology?limit=12&offset="+(map*12)+"&q="+encodeURIComponent(query));
 return <><PageHead title="Network topology" sub="Explore the neighbors reported by enrolled devices and the targets configured for this tenant."/>
 <div className="stack"><Card title="Observed neighbor links"><form className="row" onSubmit={e=>{e.preventDefault();setMap(0);setQuery(draft)}}><input aria-label="Reporting device name or IP" maxLength={128} value={draft} onChange={e=>setDraft(e.target.value)} placeholder="Device name or IP"/><button className="btn sm">Search</button></form><Async q={topology}>{devices=><>
 {devices.length ? devices.map(d=><NeighborMap key={d.id} device={d}/>) : <Empty title="No devices on this page"><a href="#/snmp">Open SNMP devices</a></Empty>}
 <Pager page={map} set={setMap} full={devices.length===12}/></>}</Async></Card>
 {session.can("monitors:write") && <Discovery/>}
 <Card title="Configured inventory"><Async q={inventory}>{items=><>
 {items.length ? <Table label="Configured targets"><thead><tr><th>Source</th><th>Name</th><th>Destination</th></tr></thead><tbody>
 {items.map(i=><tr key={i.kind+i.id}><td>{i.kind.toUpperCase()}</td><td><a href={"#/"+paths[i.kind]+"/"+i.id}>{i.name}</a></td><td>{i.target}</td></tr>)}</tbody></Table> : <Empty title="No configured targets on this page"/>}
 <Pager page={inv} set={setInv} full={items.length===25}/></>}</Async></Card></div></>;
}
