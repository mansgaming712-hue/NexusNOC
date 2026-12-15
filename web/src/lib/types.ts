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
  /** The MSP this tenant is a customer of, or null. */
  parent_tenant_id: number | null;
  /** True for a managed service provider that has customer tenants. */
  msp: boolean;
}

/** A tenant this session may work in (GET /api/v1/auth/tenants). */
export interface TenantChoice {
  id: number;
  name: string;
  msp: boolean;
  parent_tenant_id: number | null;
  home: boolean;
  current: boolean;
}

export interface SwitchableTenants {
  tenants: TenantChoice[];
  current: number;
  home: number;
  /** An MSP role without two-factor authentication cannot leave its own tenant. */
  mfa_required: boolean;
}

export interface TenantRollup {
  monitors: { total: number; paused: number; up: number; down: number; degraded: number; pending: number };
  devices: { total: number; available: number; failed: number; pending: number };
  incidents: { open: number; acknowledged: number; critical: number };
  agents: number;
}

export interface MSPCustomer extends Tenant {
  rollup: TenantRollup;
}

export interface MSPOverview {
  msp: { id: number; name: string };
  customers: number;
  totals: TenantRollup;
  attention: { tenant_id: number; name: string; monitors_down: number; devices_failed: number; incidents_open: number; incidents_critical: number }[];
  incidents: (Incident & { tenant_id: number; tenant_name: string })[];
}

export interface Me {
  csrf: string;
  demo: boolean;
  mfa_pending: false;
  permissions: string[];
  tenant: Tenant;
  user: User;
  version: string;
  /** The user's own tenant; differs from tenant.id while working in another tenant. */
  home_tenant_id: number;
  /** True while this session works in a tenant other than the user's own. */
  switched: boolean;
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
