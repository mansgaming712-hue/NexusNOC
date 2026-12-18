# NetFlow, IPFIX and sFlow

NexusNOC can collect flow records from routers, switches and firewalls and show who is using the bandwidth: top
sources, destinations, conversations and applications, and traffic over time per exporter and interface. It reads
NetFlow v5, NetFlow v9, IPFIX (v10) and sFlow v5 on UDP, stores per-minute summaries per tenant and shows them under
**Monitor → Flows**.

The collector is written in Go's standard library only and is off until you give it a port.

## Setup

1. Turn the collector on with `NEXUSNOC_FLOW_LISTEN`, for example `NEXUSNOC_FLOW_LISTEN=:2055`
   ([configuration](configuration.md#netflow-ipfix-and-sflow)). One port accepts all four formats; the format is
   recognised from each packet's version field. List up to eight addresses separated by commas if your exporters use
   different ports, for example `:2055,:4739,:6343`. In a container, publish the ports as UDP
   (`-p 2055:2055/udp`).
2. Make sure the exporter's address is authorized: it must be inside `NEXUSNOC_ALLOW_CIDRS` or the tenant's target
   scope, the same rule as SNMP devices.
3. As a tenant administrator, open **Monitor → Flows**, choose **Enroll exporter**, and give it a name and the source
   address the device sends flow packets from (often its loopback or management address, not the interface facing the
   collector). The API equivalent is `POST /api/v1/flows/exporters`.
4. Point the device at the collector. Typical settings:
   - NetFlow v9 or IPFIX: active timeout 60 seconds, inactive timeout 15 seconds, template refresh at least every
     few minutes (NexusNOC forgets a template that hasn't been refreshed for an hour).
   - sFlow: flow samples with the raw packet header; counter samples are counted but not stored.

Traffic appears a minute or two after the device starts sending: each minute is stored a few seconds after it ends.

## What is accepted

- **Only enrolled exporters.** A packet is decoded only when its source address is an exporter that exactly one
  tenant has enrolled and that is still inside that tenant's scope. Everything else is dropped before parsing and
  counted in `nexusnoc_flow_unknown_source_total`. An address enrolled by two tenants is dropped, because the sender
  can't be told apart. Changes to enrolment or scope apply within 30 seconds, and at once for changes made in the UI
  or API.
- **NetFlow v5**: up to 30 records a packet; the header's sampling interval is applied.
- **NetFlow v9 and IPFIX**: templates and options templates. Records use IPv4 or IPv6 addresses (from a template
  with both, the IPv6 ones when the IPv4 fields are zero), protocol, ports,
  input and output interface, bytes and packets (v9 `IN_BYTES`/`IN_PKTS`, falling back to `OUT_BYTES`/`OUT_PKTS`; IPFIX
  delta counters 1, 2, 23 and 24). IPFIX total counters (85, 86) are not used.
  Templates are cached per exporter and observation domain (v9 source id), so two line cards or VRFs with the same
  template id don't collide. IPFIX enterprise-specific fields and variable-length fields are skipped safely; template
  withdrawals are honoured.
- **sFlow v5**: flow samples (normal and expanded) with a raw packet header (Ethernet with up to two VLAN tags, IPv4
  including fragments, IPv6 with extension headers, TCP, UDP, SCTP) or sampled IPv4/IPv6 records. Each sample counts
  as one packet of the sampled frame length.
- **Sampling.** Counters are multiplied by the sampling rate so reports show estimated real traffic. The rate comes,
  in order of preference, from the exporter's **Sampling rate** field in NexusNOC (set it when the device samples
  but doesn't report the rate), the record itself (field 34 or 50, or IPFIX 305 and 306), the sampler the record names (v9 field 48, IPFIX 302) as
  described in the exporter's options data, a rate the options data gives for the whole observation domain, the v5
  header, or the sFlow sample. A rate of 0 or above 16,777,216 is ignored.

## Storage and retention

Records are added up per tenant and minute into buckets keyed by exporter, source, destination, protocol, ports and
input and output interface. Each minute keeps only the `NEXUSNOC_FLOW_TOP_N` biggest keys per tenant (200 by default,
by bytes). The rest is not lost: it is folded into an **other** row per exporter and interface pair, so bandwidth
totals and per-interface charts stay exact while top-talker tables cover the busiest flows. The Flows page says how
much traffic fell outside the top lists.

Buckets follow `NEXUSNOC_RETENTION_RAW_DAYS` (7 days by default) and are deleted in small batches every 10 minutes.
Removing an exporter removes its buckets. The time stored is the minute the packet arrived at NexusNOC, not the flow
start time in the record, because exporter clocks are often wrong and long-lived flows are reported late; a flow
exported with a long active timeout is counted in the minute it was exported.

Bounds that keep memory and disk use predictable:

| Limit | Value |
|---|---|
| Exporters | 64 per tenant, 1,024 per server |
| Packets per exporter | 5,000 a second, bursts of 10,000 (the rest dropped and counted) |
| Records per packet | 4,096 read (kept or not) |
| Templates | 256 per observation domain, 16 domains per exporter, 16,384 per server, 128 fields per template |
| Keys per tenant and minute | 20,000 (the rest added to the other row) |
| Keys held in memory | 200,000 across tenants |
| Other rows per tenant and minute | 256 (beyond that, one row per exporter) |

## Reports

- **Top talkers**: `GET /api/v1/flows/top` with `by` = `src`, `dst`, `conversation` (both directions of a host pair
  together) or `application` (protocol and the lower of the two ports, for TCP, UDP and SCTP).
- **Bandwidth**: `GET /api/v1/flows/bandwidth`, for all exporters or one (`exporter_id`), optionally one interface
  (`if_index`) and direction (`direction` = `in` or `out`). The step is chosen so a range has at most 720 points.
  Each point's rate is averaged over the minutes in it that had flow records; a period without records is a gap, not
  zero.
- **Interfaces**: `GET /api/v1/flows/exporters/{id}/interfaces` lists the interface indexes an exporter reported,
  named from an SNMP device of the same tenant at the same address when there is one.

All reports take `from_ms` and `to_ms` (Unix milliseconds; default the last hour; at most 31 days) and need the
`read` permission. Enrolling, editing and removing exporters needs `snmp:manage` (tenant and super administrators)
and a browser session, and is written to the audit log. Exporter changes are limited to 24 a minute per tenant.

## Monitoring the collector

`/metrics` exposes `nexusnoc_flow_packets_received_total`, `nexusnoc_flow_unknown_source_total`,
`nexusnoc_flow_rate_limited_total`, `nexusnoc_flow_unsupported_total`, `nexusnoc_flow_malformed_total`,
`nexusnoc_flow_no_template_total` (data that arrived before its template, normal for a few minutes after a restart),
`nexusnoc_flow_templates_refused_total`, `nexusnoc_flow_records_total`, `nexusnoc_flow_records_invalid_total`,
`nexusnoc_flow_records_truncated_total`, `nexusnoc_flow_records_overflow_total`, `nexusnoc_flow_rows_stored_total`,
`nexusnoc_flow_store_errors_total` and the `nexusnoc_flow_listeners` gauge. The Flows page shows, per exporter, the
protocol seen, records counted, packets dropped and when the last flow arrived.

## Security notes

- UDP has no authentication. Anyone who can send packets with an enrolled exporter's source address can add traffic
  to that tenant's reports, and with the per-exporter rate limit can also crowd out that exporter's real packets.
  Keep the collector port on a management network or filter it to your exporters at the firewall.
- Every decoder bounds-checks each read, caps record, template and sample counts, and never allocates from a length
  in the packet; they are fuzzed (`FuzzDecodeV5`, `FuzzDecodeV9`, `FuzzDecodeIPFIX`, `FuzzDecodeSFlow`,
  `FuzzParseEthernet`, `FuzzDecode`).
- Exporters, buckets and every query are scoped to the tenant; another tenant's exporter id returns 404. A bucket
  can't reference another tenant's exporter (enforced by a composite foreign key).
- Flow data shows who talked to whom. Treat read access to a tenant as access to its traffic metadata.

## Not built yet

Flow alert rules, AS and geolocation enrichment, MPLS and VXLAN inner headers, NetFlow v1/v7/v8, sFlow counter
sample storage, relays (the packet's source address must be the exporter) and per-flow (unaggregated) storage.
