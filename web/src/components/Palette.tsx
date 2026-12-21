import { useEffect, useMemo, useRef, useState } from "react";
import { get } from "../lib/api";
import { navigate } from "../lib/router";
import type { Incident, MTRListItem, Monitor } from "../lib/types";
import { Icon, type IconName } from "./Icons";
import { t as tr } from "../lib/i18n";

export interface Command {
  id: string;
  label: string;
  group: string;
  icon?: IconName;
  run: () => void;
  keywords?: string;
}

function score(q: string, c: Command): number {
  const hay = (c.label + " " + (c.keywords ?? "") + " " + c.group).toLowerCase();
  if (!q) return 1;
  let s = 0;
  for (const w of q.toLowerCase().split(/\s+/).filter(Boolean)) {
    const i = hay.indexOf(w);
    if (i < 0) return 0;
    s += i === 0 ? 3 : hay[i - 1] === " " ? 2 : 1;
  }
  return s;
}

/** Command palette and global search (Ctrl/Cmd+K). Searches monitors, MTR targets and incidents live. */
export function Palette({ commands, onClose }: { commands: Command[]; onClose: () => void }) {
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const [dyn, setDyn] = useState<Command[]>([]);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => input.current?.focus(), []);
  useEffect(() => {
    let alive = true;
    Promise.allSettled([get<Monitor[]>("/api/v1/monitors"), get<MTRListItem[]>("/api/v1/mtr"), get<Incident[]>("/api/v1/incidents?status=active")]).then(([m, t, i]) => {
      if (!alive) return;
      const out: Command[] = [];
      if (m.status === "fulfilled")
        m.value.forEach((x) => out.push({ id: "m" + x.id, label: x.name, group: tr("Monitor"), icon: "monitors", keywords: `${x.target} ${x.kind} ${x.tags}`, run: () => navigate(`/monitors/${x.id}`) }));
      if (t.status === "fulfilled")
        t.value.forEach((x) => out.push({ id: "t" + x.target.id, label: x.target.name, group: "MTR", icon: "mtr", keywords: x.target.target, run: () => navigate(`/mtr/${x.target.id}`) }));
      if (i.status === "fulfilled")
        i.value.forEach((x) => out.push({ id: "i" + x.id, label: x.title, group: tr("Incident"), icon: "incidents", keywords: x.severity, run: () => navigate(`/incidents/${x.id}`) }));
      setDyn(out);
    });
    return () => {
      alive = false;
    };
  }, []);
  const items = useMemo(() => {
    const all = [...commands, ...dyn];
    return all
      .map((c) => ({ c, s: score(q, c) }))
      .filter((x) => x.s > 0)
      .sort((a, b) => b.s - a.s)
      .slice(0, 40)
      .map((x) => x.c);
  }, [q, commands, dyn]);
  const selected = Math.max(0, Math.min(sel, items.length - 1));
  const run = (c?: Command) => {
    if (!c) return;
    onClose();
    c.run();
  };
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="dialog palette" role="dialog" aria-modal="true" aria-label={tr("Command palette")}>
        <input
          ref={input}
          value={q}
          placeholder={tr("Search monitors, paths, incidents, or type a command")}
          aria-label={tr("Search")}
          role="combobox"
          aria-expanded="true"
          aria-controls="palette-list"
          aria-activedescendant={items[selected] ? "pc-" + items[selected].id : undefined}
          onChange={(e) => {setQ(e.target.value); setSel(0);}}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") {
              e.preventDefault();
              setSel((s) => Math.min(items.length - 1, s + 1));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setSel((s) => Math.max(0, s - 1));
            } else if (e.key === "Enter" && !e.nativeEvent.isComposing) {e.preventDefault(); run(items[selected]);}
            else if (e.key === "Escape") onClose();
          }}
        />
        <ul id="palette-list" role="listbox">
          {items.length === 0 && <li className="faint">{tr("Nothing matches.")}</li>}
          {items.map((c, i) => (
            <li key={c.id} id={"pc-" + c.id} role="option" aria-selected={i === selected} onMouseEnter={() => setSel(i)} onClick={() => run(c)}>
              {c.icon && <Icon name={c.icon} />}
              <span className="ellipsis">{c.label}</span>
              <span className="group">{c.group}</span>
            </li>
          ))}
        </ul>
        <div className="hint">
          <span>{tr("↑↓ to move")}</span>
          <span>{tr("Enter to open")}</span>
          <span>{tr("Esc to close")}</span>
        </div>
      </div>
    </div>
  );
}
