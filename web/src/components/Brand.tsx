// The NexusNOC mark: an N drawn as a path between two nodes. The two filled
// nodes are the probe and the target; the stroke is the path being measured.

export function Symbol({ size = 22, title = "NexusNOC" }: { size?: number; title?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" role="img" aria-label={title} className="brand-symbol">
      <rect width="32" height="32" rx="7" fill="currentColor" className="brand-tile" />
      <path d="M9 23V9l14 14V9" fill="none" stroke="var(--brand-stroke, #e8ecef)" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="9" cy="9" r="2.6" fill="var(--brand-node, #2fb59a)" />
      <circle cx="23" cy="23" r="2.6" fill="var(--brand-node, #2fb59a)" />
    </svg>
  );
}

export function Wordmark({ size = 15 }: { size?: number }) {
  return (
    <span className="wordmark" aria-label="NexusNOC">
      <Symbol size={Math.round(size * 1.45)} title="" />
      <span className="wordmark-text" aria-hidden="true">
        Nexus<b>NOC</b>
      </span>
    </span>
  );
}
