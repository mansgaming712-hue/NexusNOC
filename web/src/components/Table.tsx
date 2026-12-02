import type { ReactNode } from "react";

export function Table({ label, children }: {label: string; children: ReactNode}) {
  return <div className="table-wrap" role="region" aria-label={label} tabIndex={0}>
    <table className="t" aria-label={label}>{children}</table>
  </div>;
}
