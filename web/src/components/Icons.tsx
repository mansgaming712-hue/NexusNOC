// Line icons, 16px, 1.5 stroke. Drawn for this project.
import type { ReactElement } from "react";

const P: Record<string, ReactElement> = {
  overview: <path d="M2.5 2.5h4.5v5h-4.5zM9 2.5h4.5v3H9zM9 7.5h4.5v6H9zM2.5 9.5h4.5v4h-4.5z" />,
  wall: <path d="M1.5 3h13v8.5h-13zM5.5 14h5M8 11.5V14" />,
  monitors: <path d="M1.5 8h3l1.5-4 3 8 1.5-4h4" />,
  mtr: <path d="M2.5 13.5a1.5 1.5 0 1 0 0-.01M13.5 3.5a1.5 1.5 0 1 0 0-.01M3.5 12 7 8.5l2 2 3.5-5.5" />,
  incidents: <path d="M8 1.8 14.6 13.5H1.4zM8 6v3.5M8 11.4v.1" />,
  rules: <path d="M2.5 4h7M12 4h1.5M2.5 8h2M7 8h6.5M2.5 12h7M12 12h1.5M10.5 2.5v3M5.5 6.5v3M10.5 10.5v3" />,
  channels: <path d="M2.5 3.5h11v7h-6l-3 2.5v-2.5h-2z" />,
  maintenance: <path d="M2.5 3.5h11v10h-11zM2.5 6.5h11M5.5 2v3M10.5 2v3M5.5 9.5h2" />,
  sites: <path d="M8 14s4.5-4.2 4.5-7.5a4.5 4.5 0 0 0-9 0C3.5 9.8 8 14 8 14zM8 8.2a1.6 1.6 0 1 0 0-.01" />,
  reports: <path d="M3.5 1.5h6l3 3v10h-9zM9.5 1.5v3h3M5.5 8.5h5M5.5 11h5" />,
  users: <path d="M6 7.5a2.5 2.5 0 1 0 0-.01M1.5 13.5c.5-2.3 2.3-3.5 4.5-3.5s4 1.2 4.5 3.5M11 3.2a2.3 2.3 0 0 1 0 4.4M12.5 10.3c1 .5 1.7 1.6 2 3.2" />,
  tokens: <path d="M10 2.5a3.5 3.5 0 1 1-2.9 5.4L2.5 12.5v1.5H4.5v-1.5H6v-1.5h1.5l.5-.5" />,
  audit: <path d="M3.5 1.5h9v13h-9zM6 4.5h4M6 7.5h4M6 10.5h2" />,
  system: <path d="M8 5.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M3.4 12.6l1.4-1.4M11.2 4.8l1.4-1.4" />,
  account: <path d="M8 7.5a3 3 0 1 0 0-.01M2.5 14.5c.6-2.8 2.8-4.3 5.5-4.3s4.9 1.5 5.5 4.3" />,
  api: <path d="M5.5 4 2 8l3.5 4M10.5 4 14 8l-3.5 4M9 2.5l-2 11" />,
  tenants: <path d="M2 14V4.5L6 2.5v11.5M6 6h4.5v8M10.5 8.5H14V14M1 14h14" />,
  search: <path d="M7 12a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM10.6 10.6 14 14" />,
  sun: <path d="M8 5a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM8 1v1.5M8 13.5V15M1 8h1.5M13.5 8H15M3 3l1 1M12 12l1 1M3 13l1-1M12 4l1-1" />,
  moon: <path d="M13.5 9.5A5.5 5.5 0 0 1 6.5 2.5a5.5 5.5 0 1 0 7 7z" />,
  plus: <path d="M8 3v10M3 8h10" />,
  logout: <path d="M6 2.5H2.5v11H6M10.5 5 13.5 8l-3 3M13.5 8H6" />,
  external: <path d="M9.5 2.5h4v4M13.5 2.5 7.5 8.5M12 9.5v4h-9.5V4H6.5" />,
  download: <path d="M8 2v8.5M4.5 7 8 10.5 11.5 7M2.5 13.5h11" />,
  refresh: <path d="M13.5 8A5.5 5.5 0 1 1 11.8 4M13.5 2v3.5H10" />,
  close: <path d="M3.5 3.5l9 9M12.5 3.5l-9 9" />,
  check: <path d="M3 8.5 6.5 12 13 4.5" />,
  globe: <path d="M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM1.5 8h13M8 1.5c1.8 1.8 2.7 4 2.7 6.5S9.8 12.7 8 14.5M8 1.5C6.2 3.3 5.3 5.5 5.3 8s.9 4.7 2.7 6.5" />,
  topology: <path d="M8 6.5a1.5 1.5 0 1 0 0-.01M3 13a1.5 1.5 0 1 0 0-.01M13 13a1.5 1.5 0 1 0 0-.01M3 3.5a1.5 1.5 0 1 0 0-.01M13 3.5a1.5 1.5 0 1 0 0-.01M4.2 4.4 6.8 7M11.8 4.4 9.2 7M7 9.1 4 11.8M9 9.1l3 2.7" />,
  flows: <path d="M1.5 4.5h9M8 2l2.5 2.5L8 7M14.5 11.5h-9M8 9l-2.5 2.5L8 14" />,
  list: <path d="M5.5 4h8M5.5 8h8M5.5 12h8M2.5 4h.1M2.5 8h.1M2.5 12h.1" />,
  zoomIn: <path d="M7 12a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM10.6 10.6 14 14M5 7h4M7 5v4" />,
  zoomOut: <path d="M7 12a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM10.6 10.6 14 14M5 7h4" />,
  fit: <path d="M2 5.5V2h3.5M10.5 2H14v3.5M14 10.5V14h-3.5M5.5 14H2v-3.5" />,
};

export type IconName = keyof typeof P;

export function Icon({ name, size = 16, label }: { name: IconName; size?: number; label?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" role={label ? "img" : undefined} aria-label={label} aria-hidden={label ? undefined : true}>
      {P[name]}
    </svg>
  );
}
