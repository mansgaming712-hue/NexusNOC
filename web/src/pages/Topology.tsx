import { useState } from "react";
import { useGet } from "../lib/hooks";
import { dateTime } from "../lib/format";
import { Async, Card, Empty, PageHead } from "../components/ui";
import { Table } from "../components/Table";

interface Neighbor { local_port: number; chassis_type: number; chassis_id_hex: string; port_type: number; port_id_hex: string; system_name?: string }
interface Device { id: number; name: string; address: string; poll_state: string; observed_ms: number; neighbors: Neighbor[] | null }
interface Item { kind: "snmp" | "monitor" | "mtr"; id: number; name: string; target: string }
const paths = {snmp:"snmp", monitor:"monitors", mtr:"mtr"};

function Pager({page, set, full}: {page:number; set:(p:number)=>void; full:boolean}) {
 return <div className="row"><button className="btn sm" disabled={!page} onClick={()=>set(page-1)}>Previous</button>
 <span>Page {page+1}</span><button className="btn sm" disabled={!full} onClick={()=>set(page+1)}>Next</button></div>;
}

function NeighborMap({device}: {device:Device}) {
 return <details className="topology-device"><summary><strong>{device.name}</strong> · {device.address} · {device.poll_state}</summary>
 <p>{device.observed_ms ? "Last successful poll " + dateTime(device.observed_ms) : "Awaiting first measurement"}</p>
 {device.neighbors?.length ? <ul aria-label="Reported neighbor links">{device.neighbors.map(n=>
 <li key={[n.local_port,n.chassis_type,n.chassis_id_hex,n.port_type,n.port_id_hex].join("/")}><span>Local LLDP port {n.local_port}</span> → <strong>{n.system_name || "Unnamed neighbor"}</strong>
 <div className="sub">Chassis ID (type {n.chassis_type}, hex) {n.chassis_id_hex} · Port ID (type {n.port_type}, hex) {n.port_id_hex}</div></li>)}</ul> : <p>No LLDP neighbors available from this observation.</p>}
 <a href={"#/snmp/"+device.id}>Open device interfaces</a></details>;
}

export function TopologyPage() {
 const [inv,setInv]=useState(0),[map,setMap]=useState(0);
 const inventory=useGet<Item[]>("/api/v1/inventory?limit=25&offset="+(inv*25));
 const topology=useGet<Device[]>("/api/v1/topology?limit=12&offset="+(map*12));
 return <><PageHead title="Network topology" sub="Explore the neighbors reported by enrolled devices and the targets configured for this tenant."/>
 <div className="stack"><Card title="LLDP neighbor links"><Async q={topology}>{devices=><>
 {devices.length ? devices.map(d=><NeighborMap key={d.id} device={d}/>) : <Empty title="No devices on this page"><a href="#/snmp">Open SNMP devices</a></Empty>}
 <Pager page={map} set={setMap} full={devices.length===12}/></>}</Async></Card>
 <Card title="Configured inventory"><Async q={inventory}>{items=><>
 {items.length ? <Table label="Configured targets"><thead><tr><th>Source</th><th>Name</th><th>Destination</th></tr></thead><tbody>
 {items.map(i=><tr key={i.kind+i.id}><td>{i.kind.toUpperCase()}</td><td><a href={"#/"+paths[i.kind]+"/"+i.id}>{i.name}</a></td><td>{i.target}</td></tr>)}</tbody></Table> : <Empty title="No configured targets on this page"/>}
 <Pager page={inv} set={setInv} full={items.length===25}/></>}</Async></Card></div></>;
}
