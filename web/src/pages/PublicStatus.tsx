import { useState, type FormEvent } from "react";
import { Wordmark } from "../components/Brand";
import { Async, Card, DemoTag, Field, Pill } from "../components/ui";
import { del, put } from "../lib/api";
import { dateTime } from "../lib/format";
import { useGet } from "../lib/hooks";

interface Publication { key?: string; label?: string }
interface Status { label: string; status: string; observed_at: number | null; demo: boolean }

export function PublicStatus({ shareKey }: { shareKey: string }) {
  const q = useGet<Status>("/api/v1/status/" + encodeURIComponent(shareKey), 15000);
  return <main className="public-status stack">
    <Wordmark />
    {q.error ? <div role="status"><h1>Status unavailable</h1><p>{q.error.status === 404 ? "This service has no public status page at this address." : "The latest status could not be retrieved."}</p></div> :
      <Async q={q}>{(d) => <Card>
        <div className="stack">
          <div className="row"><h1>{d.label}</h1>{d.demo && <DemoTag />}</div>
          <div aria-live="polite"><Pill status={d.status}>{({up:"Up", down:"Down", paused:"Paused", unavailable:"Unavailable"} as Record<string,string>)[d.status]}</Pill></div>
          <p>{d.observed_at === null ? "Awaiting the first local measurement." : "Last local measurement · " + dateTime(d.observed_at)}</p>
          {d.status === "unavailable" && d.observed_at !== null && <p>The last measurement is too old to show current service health.</p>}
        </div>
      </Card>}</Async>}
  </main>;
}

export function PublicationSettings({ id }: { id: number }) {
  const path = "/api/v1/monitors/" + id + "/publication";
  const q = useGet<Publication>(path);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function change(e: FormEvent, remove: boolean) {
    e.preventDefault();
    setError(""); setBusy(true);
    try {
      if (remove) await del(path); else await put(path, {label: label.trim()});
      setLabel(""); q.reload();
    } catch (err) { setError((err as Error).message); }
    finally { setBusy(false); }
  }
  return <Card title="Public status page"><Async q={q}>{(p) => <div className="stack">
    {p.key ? <form className="row" onSubmit={e => void change(e, true)}>
      <a href={"#/status/" + p.key} target="_blank" rel="noreferrer">View public page for {p.label}</a>
      <button className="btn" disabled={busy}>Revoke link</button>
    </form> : <form className="form" onSubmit={e => void change(e, false)}>
      <Field label="Public service name" help="Anyone with the link can see this name, the latest check time and service state.">
        <input value={label} onChange={e => setLabel(e.target.value)} maxLength={100} required />
      </Field>
      <div><button className="btn" disabled={busy || !label.trim()}>Publish status page</button></div>
    </form>}
    {error && <p className="err" role="alert">{error}</p>}
  </div>}</Async></Card>;
}
