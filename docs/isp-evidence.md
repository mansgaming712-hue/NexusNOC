# ISP evidence timeline

Under **Reports**, choose a monitored service and optionally one MTR path. The evidence report includes a chronological timeline of the highest-loss five-minute buckets, their successful-check p95 where available, incident opens and recoveries, and observed hop changes. An incident already open at the beginning of the report appears in its incident list.

Select an enrolled SNMP device and interface to include up to 32 recent interface samples within the report window. Ingress and egress utilization remain independently unavailable when their counters cannot support a rate. Enter a public prefix and apply the source selection to query the existing RIPEstat provider for the final hour of the report. This sends the entered prefix to RIPEstat. The report identifies RRC00, the observed peer, AS path where supplied, collection window and provider status. Local evidence remains available during a provider outage.

The authenticated report endpoint accepts optional `mtr_id`, `device_id` together with `if_index`, and `routing_prefix`. Monitor, MTR and device IDs must belong to the active tenant. Use `from` and `to` as Unix milliseconds. Comparisons are operator-selected. Shared timing alone cannot establish a physical dependency or the cause of an outage. The report displays the selection limits before printing or saving as PDF.
