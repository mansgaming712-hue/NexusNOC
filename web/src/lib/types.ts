// Shapes returned by the NocTower REST API (see /api/v1/openapi.json).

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
  // false while the tenant uses the server default (NOCTOWER_CORRELATION_WINDOW_S)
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
  escalation_policy_id?: number | null;
  enabled: boolean;
}

export interface OnCallMember {
  user_id?: number | null;
  channel_id?: number | null;
  label: string;
  has_contact?: boolean;
}

export interface OnCallActive {
  label: string;
  user_id?: number | null;
  channel_id?: number | null;
  override: boolean;
  has_contact?: boolean;
}

export interface OnCallSchedule {
  id: number;
  name: string;
  timezone: string;
  rotation_kind: string;
  rotation_hours: number;
  handoff_ms: number;
  members: OnCallMember[];
  current_oncall: OnCallActive | null;
  created_at: number;
}

export interface EscalationStep {
  id?: number;
  step_order?: number;
  delay_min: number;
  target_kind: "channel" | "schedule" | "user";
  target_id: number;
  has_contact?: boolean;
}

export interface EscalationPolicy {
  id: number;
  name: string;
  repeat_count: number;
  enabled: boolean;
  steps: EscalationStep[];
  created_at: number;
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
  /** Where the account signs in: local (password), saml or ldap. Present in user lists. */
  auth_source?: "local" | "saml" | "ldap";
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
  auth_source?: "local" | "saml" | "ldap";
  /** False for accounts created by single sign-on, which have no password. */
  password_login?: boolean;
  /** The user's own tenant; differs from tenant.id while working in another tenant. */
  home_tenant_id: number;
  /** True while this session works in a tenant other than the user's own. */
  switched: boolean;
}

export interface SSOGroupRole {
  group: string;
  role: string;
}

export interface SSOConfig {
  configured: boolean;
  saml: {
    enabled: boolean;
    idp_entity_id: string;
    idp_sso_url: string;
    idp_certs: string;
    email_attr: string;
    name_attr: string;
    groups_attr: string;
    sp_entity_id: string;
    sp_acs_url: string;
    sp_cert: string;
  };
  ldap: {
    enabled: boolean;
    url: string;
    start_tls: boolean;
    allow_plaintext: boolean;
    ca_cert: string;
    bind_dn: string;
    bind_password_configured: boolean;
    base_dn: string;
    user_filter: string;
    email_attr: string;
    name_attr: string;
    group_attr: string;
  };
  group_roles: SSOGroupRole[];
  default_role: string;
  jit: boolean;
  sso_required: boolean;
  domains: string[];
  max_role: string;
  updated_at: number;
  public_url_configured: boolean;
  ldap_plaintext_allowed: boolean;
  can_edit_domains: boolean;
  assignable_roles: string[];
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

export interface FlowLive {
  protocol: string;
  packets: number;
  records: number;
  dropped: number;
  last_packet_ms: number;
  templates: number;
}

export interface FlowExporter {
  id: number;
  name: string;
  address: string;
  sampling_rate: number;
  created_ms: number;
  last_seen_ms: number;
  in_scope: boolean;
  live: FlowLive | null;
}

export interface FlowExporters {
  exporters: FlowExporter[];
  listening: boolean;
  top_n: number;
  limit: number;
}

export type FlowBy = "src" | "dst" | "conversation" | "application";

export interface FlowTopItem {
  address?: string;
  a?: string;
  b?: string;
  protocol?: number;
  port?: number;
  bytes: number;
  packets: number;
  flows: number;
}

export interface FlowTop {
  by: FlowBy;
  from_ms: number;
  to_ms: number;
  total_bytes: number;
  total_packets: number;
  other_bytes: number;
  other_packets: number;
  items: FlowTopItem[];
}

/** One bucket of a flow bandwidth series. */
export interface FlowRatePoint {
  ts_ms: number;
  bytes: number;
  packets: number;
  minutes: number;
  bps: number;
  pps: number;
}

export interface FlowBandwidth {
  from_ms: number;
  to_ms: number;
  step_ms: number;
  exporter_id: number;
  if_index: number;
  direction: "in" | "out";
  points: FlowRatePoint[];
}

export interface FlowInterface {
  index: number;
  name?: string;
  in_bytes: number;
  out_bytes: number;
}

export interface TicketSettings {
  base_url: string;
  auth: string;
  username?: string;
  project_key?: string;
  issue_type?: string;
  resolve_transition?: string;
  assignment_group?: string;
  close_code?: string;
  resolved_state?: string;
  priority?: Record<string, string>;
  min_severity: string;
  skip_comments?: boolean;
}

export interface TicketIntegration {
  id: number;
  tenant_id: number;
  name: string;
  kind: "jira" | "servicenow";
  enabled: boolean;
  use_env: boolean;
  settings: TicketSettings;
  credentials_configured: boolean;
  created_at: number;
  updated_at: number;
}

export interface TicketLink {
  id: number;
  integration_id: number;
  incident_id: number;
  integration_name: string;
  kind: string;
  external_key: string;
  external_id: string;
  url: string;
  state: "pending" | "open" | "resolved" | "failed";
  attempts: number;
  last_error: string;
  updated_at: number;
}

export interface TicketDelivery {
  id: number;
  integration_id: number;
  incident_id: number | null;
  ts: number;
  action: string;
  status: string;
  attempts: number;
  external_key: string;
  error: string;
}
