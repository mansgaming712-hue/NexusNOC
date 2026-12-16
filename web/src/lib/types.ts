// Shapes returned by the NexusNOC REST API (see /api/v1/openapi.json).

export type Status = "up" | "down" | "degraded" | "pending" | "paused" | "stale";

export interface Summary {
  sent: number;
  received: number;
  loss_pct: number;
  min_ms: number | null;
  avg_ms: number | null;
  max_ms: number | null;
  stddev_ms: number | null;
  jitter_ms: number | null;
  p50_ms: number | null;
  p95_ms: number | null;
  p99_ms: number | null;
  last_ms: number | null;
}

export interface Live {
  monitor_id: number;
  name: string;
  kind: string;
  target: string;
  status: Status;
  last_at: string;
  last_ok: boolean;
  last_rtt_ms: number | null;
  last_error?: string;
  detail?: Record<string, unknown>;
  summary: Summary;
  demo: boolean;
  agent_id?: number;
}

export interface Monitor {
  id: number;
  tenant_id: number;
  site_id: number | null;
  agent_id: number | null;
  name: string;
  kind: string;
  target: string;
  port: number;
  interval_s: number;
  timeout_ms: number;
  options: Record<string, string>;
  tags: string;
  enabled: boolean;
  demo: boolean;
  depends_on?: number | null;
  created_at: number;
  live?: Live;
}

export interface Point {
  t: number;
  ok: boolean;
  ms?: number;
}

export interface Incident {
  id: number;
  rule_id: number | null;
  monitor_id: number | null;
  fingerprint: string;
  title: string;
  severity: "critical" | "warning" | "info";
  status: "open" | "acknowledged" | "resolved";
  opened_at: number;
  acked_at: number;
  acked_by: number;
  assigned_to: number;
  resolved_at: number;
  last_value: number | null;
  snmp_device_id?: number;
  // Alert correlation: "" (standalone), "root", "child" (explained by root_incident_id),
  // "pending" (held for the correlation window) or "released" (opened on its own after a hold).
  correlation: "" | "root" | "child" | "pending" | "released";
  root_incident_id: number | null;
  root_node?: string;
  root_cause?: string;
  hold_until?: number;
  silent: boolean;
}

export interface CorrelationSettings {
  enabled: boolean;
  window_s: number;
  use_topology: boolean;
  anchor_device_ids: number[];
  updated_at: number;
  updated_by: number;
}

export interface CorrelationSettingsView extends CorrelationSettings {
  // false while the tenant uses the server default (NEXUSNOC_CORRELATION_WINDOW_S)
  stored: boolean;
  limits: { min_window_s: number; max_window_s: number; max_anchors: number };
}

export interface GraphNode {
  key: string;
  kind: "monitor" | "snmp_device";
  id: number;
  name: string;
  status: "up" | "down" | "suspect" | "unknown";
  parents: string[];
  reachable: boolean;
  suppressed: boolean;
  root_causes: string[];
}

export interface CorrelationGraph {
  settings: CorrelationSettings;
  nodes: GraphNode[];
  edges: { child: string; parent: string; source: "explicit" | "association" | "topology" }[];
  links: { a: string; b: string }[];
  truncated: boolean;
}

export interface IncidentCorrelation {
  incident: Incident;
  root: Incident | null;
  root_node: { key: string; kind: string; id: number; name: string; status: string } | null;
  children: Incident[];
}

export interface IncidentEvent {
  id: number;
  ts: number;
  kind: string;
  actor: string;
  message: string;
}

export interface Hop {
  ttl: number;
  addrs: Record<string, number>;
  primary: string;
  hostname: string;
  asn?: string;
  as_owner?: string;
  summary: Summary;
  note?: string;
}

export interface RouteChange {
  at?: string;
  ts?: number;
  ttl: number;
  before: string;
  after: string;
  reason: string;
}

export interface Snapshot {
  target: string;
  address: string;
  rounds: number;
  dest_ttl: number;
  hops: Hop[];
  changes: RouteChange[];
  end_to_end_loss_pct: number | null;
  confidence: string;
  limitations: string[];
  updated: string;
}

export interface MTRTarget {
  id: number;
  name: string;
  target: string;
  ipv6: boolean;
  interval_s: number;
  max_hops: number;
  enabled: boolean;
  created_at: number;
}

export interface MTRStatus {
  target_id: number;
  name: string;
  target: string;
  state: string;
  error: string;
  snapshot: Snapshot | null;
}

export interface MTRListItem {
  target: MTRTarget;
  state?: string;
  error?: string;
  rounds?: number;
  dest_ttl?: number;
  end_to_end_loss_pct?: number | null;
  changes?: number;
}

export interface Rule {
  id: number;
  name: string;
  monitor_id: number | null;
  metric: string;
  op: string;
  threshold: number;
  window: number;
  for_count: number;
  severity: string;
  cooldown_s: number;
  channel_ids: number[];
  enabled: boolean;
}

export interface Channel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  created_at: number;
  summary?: string;
}

export interface Delivery {
  id: number;
  channel_id: number;
  incident_id: number | null;
  ts: number;
  event: string;
  status: string;
  attempts: number;
  error: string;
}

export interface Maintenance {
  id: number;
  name: string;
  starts_at: number;
  ends_at: number;
  monitor_ids: number[];
}

export interface Site {
  id: number;
  name: string;
  location: string;
}

export interface User {
  id: number;
  tenant_id: number;
  email: string;
  name: string;
  role: string;
  mfa_enabled: boolean;
  locked_until: number;
  disabled: boolean;
  created_at: number;
  last_login: number;
}

export interface Tenant {
  id: number;
  name: string;
  slug: string;
  created_at: number;
}

export interface Me {
  csrf: string;
  demo: boolean;
  mfa_pending: false;
  permissions: string[];
  tenant: Tenant;
  user: User;
  version: string;
}

export interface SLA {
  monitor_id: number;
  name: string;
  from: number;
  to: number;
  expected_checks: number;
  measured_checks: number;
  successful_checks: number;
  availability_pct: number | null;
  measured_uptime_pct: number | null;
  coverage_pct: number | null;
  source: string;
  note?: string;
}

export interface Rollup {
  bucket: number;
  sent: number;
  recv: number;
  min_us: number | null;
  max_us: number | null;
  avg_us: number | null;
  p95_us: number | null;
}

export interface Overview {
  monitors: { total: number; paused: number; by_status: Record<string, number> };
  live: Live[];
  incidents: Incident[];
  mtr: MTRStatus[];
  maintenance: Maintenance[];
  demo: boolean;
  generated_at: number;
}

export interface Agent {
  id: number;
  tenant_id: number;
  site_id: number | null;
  name: string;
  enroll_expires: number;
  created_at: number;
  enrolled_at: number;
  last_seen: number;
  version: string;
  revoked: boolean;
}
