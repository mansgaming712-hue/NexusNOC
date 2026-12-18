import { useEffect, useRef, useState, type ReactNode } from "react";
import { download, type ApiError } from "../lib/api";
import { Icon } from "./Icons";
import { t } from "../lib/i18n";

export function Card({ title, right, children, flush, className }: { title?: ReactNode; right?: ReactNode; children: ReactNode; flush?: boolean; className?: string }) {
  return (
    <section className={"card " + (className ?? "")}>
      {(title || right) && (
        <div className="card-head">
          {typeof title === "string" ? <h2>{title}</h2> : title}
          {right && <div className="right">{right}</div>}
        </div>
      )}
      <div className={"card-body" + (flush ? " flush" : "")}>{children}</div>
    </section>
  );
}

const STATUS_LABEL: Record<string, string> = {
  up: "Up",
  down: "Down",
  degraded: "Degraded",
  pending: "Pending",
  paused: "Paused",
  stale: "Stale",
  open: "Open",
  acknowledged: "Acknowledged",
  resolved: "Resolved",
  critical: "Critical",
  warning: "Warning",
  info: "Info",
  running: "Running",
  error: "Error",
};

export function Pill({ status, children }: { status: string; children?: ReactNode }) {
  return (
    <span className={"pill " + status}>
      <span className={"dot " + status} aria-hidden="true" />
      {children ?? (STATUS_LABEL[status] ? t(STATUS_LABEL[status]) : status)}
    </span>
  );
}

export function DemoTag() {
  return (
    <span className="tag-demo" title={t("Measured from the built-in demo lab, not a real network")}>
      DEMO
    </span>
  );
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

export function ErrorState({ error, retry }: { error: ApiError | Error; retry?: () => void }) {
  return (
    <div className="empty" role="alert">
      <h3>{t("Could not load this")}</h3>
      <p>{error.message}</p>
      {retry && (
        <button className="btn" onClick={retry}>
          <Icon name="refresh" /> {t("Try again")}
        </button>
      )}
    </div>
  );
}

export function Loading({ rows = 4 }: { rows?: number }) {
  return (
    <div className="card-body stack" aria-busy="true" aria-label={t("Loading")}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton" style={{ width: `${90 - i * 12}%` }} />
      ))}
    </div>
  );
}

/** Renders loading / error / content for a useGet result. */
export function Async<T>({ q, children, rows }: { q: { data?: T; error?: ApiError; loading: boolean; reload: () => void }; children: (d: T) => ReactNode; rows?: number }) {
  if (q.data !== undefined) return <>{children(q.data)}</>;
  if (q.error) return <ErrorState error={q.error} retry={q.reload} />;
  return <Loading rows={rows} />;
}

export function Modal({ title, onClose, children, footer, wide }: { title: string; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    const first = ref.current?.querySelector<HTMLElement>("input,select,textarea,button");
    first?.focus();
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => {
      window.removeEventListener("keydown", k);
      prev?.focus();
    };
  }, [onClose]);
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={"dialog" + (wide ? " wide" : "")} role="dialog" aria-modal="true" aria-label={title} ref={ref}>
        <div className="dialog-head">
          <h2>{title}</h2>
          <button className="btn ghost sm" style={{ marginLeft: "auto" }} onClick={onClose} aria-label={t("Close")}>
            <Icon name="close" />
          </button>
        </div>
        <div className="dialog-body">{children}</div>
        {footer && <div className="dialog-foot">{footer}</div>}
      </div>
    </div>
  );
}

export function Field({ label, help, children, full }: { label: string; help?: ReactNode; children: ReactNode; full?: boolean }) {
  return (
    <label className={"field" + (full ? " full" : "")}>
      <span>{label}</span>
      {children}
      {help && <span className="help">{help}</span>}
    </label>
  );
}

export function PageHead({ title, sub, actions }: { title: string; sub?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {sub && <div className="sub">{sub}</div>}
      </div>
      {actions && <div className="actions">{actions}</div>}
    </div>
  );
}

export function Seg<T extends string>({ value, options, onChange, label }: { value: T; options: { value: T; label: string }[]; onChange: (v: T) => void; label: string }) {
  return (
    <div className="seg" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} aria-pressed={o.value === value} onClick={() => onChange(o.value)}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

/**
 * A file export button. The click downloads through the API layer so the file comes from the tenant this tab shows
 * (the tenant header), not from whatever tenant the browser session was switched to last in another tab. It is a
 * button, not a link to the export: opening a link in a new tab or saving it ("Save link as") would fetch the export
 * without the header.
 */
export function DownloadLink({ href, name, className, children }: { href: string; name: string; className?: string; children: ReactNode }) {
  const [err, setErr] = useState("");
  const onClick = () => {
    setErr("");
    download(href, name).catch((x: Error) => setErr(x.message));
  };
  return (
    <button type="button" className={className} onClick={onClick} title={err || undefined} aria-invalid={err ? true : undefined}>
      {children}
    </button>
  );
}
