import { useRef, useState, type FormEvent } from "react";
import { get } from "../lib/api";
import { Card, Empty, Field, PageHead } from "../components/ui";
import { RoutingWatches } from "./RoutingWatches";
import { Table } from "../components/Table";

type Kind = "prefix" | "asn" | "events" | "rpki";
interface Observation {
  collector: string;
  peer: string;
  prefix: string;
  path?: number[];
  origin?: number;
  at: string;
  type: string;
}
interface Result {
 visibility?: {prefix:string;peers:number;origins:number[]}[];
 changes?: {prefix:string;collector:string;peer:string;earlier:string;later:string;earlier_path:number[];later_path:number[];kind:string}[];
  provider: string;
  status: string;
  reason?: string;
  retrieved_at: string;
  provider_response_at: string;
  observation_start?: string;
  observation_end?: string;
  collector?: string;
  resource: string;
  prefix?: string;
  routes?: Observation[];
  prefixes?: { prefix: string; start: string; end: string }[];
  validation?: { state: string; reason: string; validator: string };
}
const labels = { prefix: "Prefix explorer", asn: "ASN explorer", events: "Routing events", rpki: "RPKI validation" };
export function RoutingPage() {
  const [kind, setKind] = useState<Kind>("prefix"),
    [result, setResult] = useState<Result>(),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false),
    [page, setPage] = useState(0);
  const generation = useRef(0);
  async function lookup(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const args = new URLSearchParams({ resource: String(f.get("resource")).trim() });
    for (const k of ["prefix", "collector", "at"]) {
      const v = f.get(k);
      if (v) args.set(k, String(v).trim());
    }
    const n = ++generation.current;
    setError("");
    setResult(undefined);
    setBusy(true);
    setPage(0);
    try {
      const data = await get<Result>("/api/v1/routing/" + kind + "?" + args);
      if (n === generation.current) setResult(data);
    } catch (e) {
      if (n === generation.current) setError((e as Error).message);
    } finally {
      if (n === generation.current) setBusy(false);
    }
  }
  const routes = result?.routes ?? [],
    prefixes = result?.prefixes ?? [],
    count = routes.length + prefixes.length;
  return (
    <>
      <PageHead title="BGP intelligence" sub="Query RIPEstat for public routing observations and route-origin validation." />
      <Card title="Public routing lookup">
        <Field label="Lookup">
          <select
            value={kind}
            onChange={(e) => {
              generation.current++;
              setKind(e.target.value as Kind);
              setResult(undefined);
              setBusy(false);
              setError("");
            }}
          >
            {Object.entries(labels).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </Field>
        <form key={kind} className="form-grid" onSubmit={lookup}>
          <Field label={kind === "rpki" || kind === "asn" ? "Origin ASN" : "Network prefix"}>
            <input name="resource" required placeholder={kind === "rpki" || kind === "asn" ? "AS3333" : "193.0.0.0/21"} />
          </Field>
          {kind === "rpki" && (
            <Field label="Network prefix">
              <input name="prefix" required placeholder="193.0.0.0/21" />
            </Field>
          )}
          {(kind === "prefix" || kind === "events") && (
            <Field label="RIS collector number">
              <input name="collector" type="number" min="0" max="99" defaultValue="0" required />
            </Field>
          )}
          {kind !== "rpki" && (
            <Field label="Observation time (UTC)" help="Optional. Use an ISO timestamp ending in Z.">
              <input name="at" placeholder="2025-01-01T00:00:00Z" />
            </Field>
          )}
          <div className="actions full">
            <button className="btn primary" disabled={busy}>
              {busy ? "Looking up…" : "Look up"}
            </button>
          </div>
        </form>
        {error && <p role="alert">{error}</p>}
      </Card>
      {result && (
        <Card title={result.resource + (result.prefix ? " · " + result.prefix : "")}>
          <p>
            {result.provider}
            {result.collector ? " · " + result.collector : ""} · Retrieved {result.retrieved_at}
          </p>
          <p>
            Provider response {result.provider_response_at}
            {result.observation_start && " · Observed " + result.observation_start + " – " + result.observation_end}
          </p>
          {result.status === "stale" && <p role="status">Stale observation · {result.reason}</p>}
          {result.visibility?.length ? <details><summary>Observed origins and reporting peers ({result.visibility.length} prefixes)</summary><ul>{result.visibility.slice(0,50).map(v=><li key={v.prefix}>{v.prefix} · {v.peers} reporting peers · {v.origins.map(a=>"AS"+a).join(", ")}</li>)}</ul></details>: null}
          {result.changes?.length ? <details><summary>Observed path and origin changes ({result.changes.length})</summary><ol>{result.changes.slice(0,50).map((c,i)=><li key={i}>{c.later} · {c.collector} · {c.peer} · {c.prefix} · {c.kind.replace("_"," ")} · {c.earlier_path.join(" → ")} to {c.later_path.join(" → ")}</li>)}</ol>{result.changes.length>50 && <p>Showing the first 50 changes. The API returns all changes in this response.</p>}</details>: null}
          {result.validation ? (
            <p>
              <strong>
                {result.status === "stale" ? "Last reported verdict" : "Reported verdict"} ·{" "}
                {result.validation.state.replace("_", " ")}
              </strong>{" "}
              · {result.validation.reason} · {result.validation.validator || "Validator unspecified"}
            </p>
          ) : !count ? (
            <Empty title="No observations returned for this query" />
          ) : (
            <>
              {routes.length > 0 && (
                <Table label="Collector observations">
                  <thead>
                    <tr>
                      <th>Observed (UTC)</th>
                      <th>Event</th>
                      <th>Prefix</th>
                      <th>Peer</th>
                      <th>AS path</th>
                      <th>Origin</th>
                    </tr>
                  </thead>
                  <tbody>
                    {routes.slice(page * 50, (page + 1) * 50).map((r, i) => (
                      <tr key={i}>
                        <td>{r.at}</td>
                        <td>{r.type}</td>
                        <td>{r.prefix}</td>
                        <td>{r.peer}</td>
                        <td>{r.path?.join(" → ") ?? "—"}</td>
                        <td>{r.origin ?? "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
              {prefixes.length > 0 && (
                <Table label="Announced prefix periods">
                  <thead>
                    <tr>
                      <th>Prefix</th>
                      <th>First observed</th>
                      <th>Last observed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {prefixes.slice(page * 50, (page + 1) * 50).map((p, i) => (
                      <tr key={i}>
                        <td>{p.prefix}</td>
                        <td>{p.start}</td>
                        <td>{p.end}</td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
              <div className="actions">
                <button className="btn" disabled={!page} onClick={() => setPage(page - 1)}>
                  Previous
                </button>
                <span>
                  {page * 50 + 1}–{Math.min(count, (page + 1) * 50)} of {count}
                </span>
                <button className="btn" disabled={(page + 1) * 50 >= count} onClick={() => setPage(page + 1)}>
                  Next
                </button>
              </div>
            </>
          )}
        </Card>
      )}
    <RoutingWatches/>
    </>
  );
}
