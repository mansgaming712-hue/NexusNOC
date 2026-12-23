# Read-only SNMP monitoring

An administrator enrolls a single numeric IPv4 or IPv6 address and UDP port. Add the address to the tenant target scope or the operator's `NOCTOWER_ALLOW_CIDRS` first. Both the server destination policy and any narrower tenant scope apply on every datagram. Prefer an exact /32 or /128 for a single agent. The collector has no automatic enrollment.

## Credentials and polling

Choose **v3 authPriv** with a USM user configured for HMAC-SHA-256 and AES-128-CFB. Give this user a read-only view of SNMPv2-MIB, IF-MIB and the ifXTable. Legacy **v2c transmits its community and measurements in cleartext**. Use an isolated management network when an agent requires v2c. Configure HTTPS before submitting credentials over a network. An administrator can rotate the secret separately from the device identity.

Session-authenticated administrators can POST `/api/v1/snmp/devices` with JSON fields `name`, `address`, `port`, `interval_seconds`, `timeout_seconds`, `retries`, `walk_mode`, and `credential`. Set credential version to `3` with `username`, `auth_password`, and `privacy_password`, or `2c` with `community`. Use PUT on `/{id}/credential` for rotation or DELETE on `/{id}` to remove the enrollment and history. These paths are relative to the device collection. Cookie-authenticated mutations require the session CSRF header. The master key seals each credential against its tenant, device ID, address and port. Back up the key with the SQLite database.

Tenant readers can list devices and GET `/{id}` for the latest successful inventory. GET `/{id}/interfaces/{index}/samples` returns newest-first history, with `limit` up to 500 and an exclusive `before_ms` cursor. All sample timestamps are Unix milliseconds. A failed poll updates the attempt status while retaining the last successful observation and its timestamp. A timeout can also result from access-view or authentication problems. It does not establish device downtime.

Defaults are a 60-second interval, 2-second request timeout, zero retries and a bulk walk. Select `next` for devices requiring GETNEXT walks. Two independent workers run by default. Configure `NOCTOWER_SNMP_WORKERS` between 1 and 32. Each poll has a 45-second deadline, a maximum of 256 interfaces, and no partial snapshots. Repeated failures increase the interval up to 15 minutes or the configured interval if longer. Enrollment is capped at 128 devices per tenant and 2,048 per instance. Interface history uses the raw retention window and a maximum of 32,768 rows per device. High-port-count devices can therefore have a shorter history.

## Interpreting interface measurements

The agent supplies sysName, sysDescr, sysObjectID, sysUpTime, ifIndex, ifName/ifDescr, admin/oper status, speed, input/output octets, errors and discards. The collector prefers high-capacity counters. Exact octet counts are decimal strings. Missing objects are null or omitted. Speed is in bits per second. Calculated traffic rates and utilization require two compatible observations, the actual elapsed time, a known speed and a stable discontinuity marker. A reboot, uptime rollover, interface index/name/description change, speed change or ambiguous counter wrap starts a new baseline. Silent counter resets without standards-compliant discontinuity indications cannot always be distinguished by an observer.

The 256-interface bound applies to one device. A device over that limit reports `inventory_limit`. A missing sysName alone does not fail an otherwise usable response. The service records raw measurements and derived rates independently of the ICMP/TCP and MTR schedulers.

## Reproduce the agent test

Set `NOCTOWER_TEST_SNMPD` to the absolute path to a Net-SNMP binary with SHA-256 support, then run `go test -race -v ./internal/snmp`. The test creates a private configuration directory and isolated agent bound to 127.0.0.1 on an ephemeral port. It checks both walk modes with v2c and v3. Apple Net-SNMP 5.6.2.1 only supports older authentication protocols. Use `NOCTOWER_TEST_SNMP_VERSIONS=2c` to run its v2c subset.

## Host resources and physical entities

When the agent exposes HOST-RESOURCES-MIB, the device page shows the arithmetic mean of processor one-minute loads. It lists each hrStorageRam pool with its reported allocation-unit size, total and used bytes. Pools can overlap and are displayed separately. ENTITY-MIB adds manufacturer and model where the chassis reports them. ENTITY-SENSOR-MIB supplies sensor type, operating state, scaling and precision. Invalid or overflow readings remain unavailable. Returned values are bounded to 256 processors, 128 storage rows, 256 physical entities and 64 sensors per poll. These optional tables may be absent even when interface polling succeeds.

References are [RFC 2790](https://www.rfc-editor.org/rfc/rfc2790), [RFC 6933](https://www.rfc-editor.org/rfc/rfc6933) and [RFC 3433](https://www.rfc-editor.org/rfc/rfc3433).

Vendor-specific hardware, physical sensor interoperability, and topology require separate validation. Standard interface support does not certify any vendor model.

Protocol references are [RFC 2863](https://www.rfc-editor.org/rfc/rfc2863), [RFC 3418](https://www.rfc-editor.org/rfc/rfc3418), [RFC 7860](https://www.rfc-editor.org/rfc/rfc7860) and [RFC 3826](https://www.rfc-editor.org/rfc/rfc3826). The wire client is [GoSNMP](https://github.com/gosnmp/gosnmp) under its BSD license.

## Alert rules

In **Alert rules**, select an SNMP metric to apply a rule to enrolled devices in the tenant. Poll failure, administratively up interfaces reporting down, utilization, errors and discards per second, CPU load, RAM utilization and Celsius temperature are supported. A rule evaluates the largest observed interface, RAM pool or sensor reading on each successful poll. The incident names the contributing source at opening and links to the enrolled device. Coverage follows the device’s current MIB view. An absent metric interrupts its streak. Poll failures do not supply values for CPU, interfaces or sensors. A poll failure alone does not establish the cause of the failure.

The existing engine applies consecutive breach/recovery counts, tenant maintenance windows, cooldowns, delivery limits and the selected notification channels. A new enrollment has no default alert rules.

## Hourly history

The Interface analytics page retains hourly sample counts, direction-specific valid-rate counts, arithmetic means and peaks independently of raw history. Each rate belongs to the UTC hour of its second reading. A missing rate is excluded from the mean. An observed zero contributes to it. Names and descriptions distinguish different interfaces that used the same index within an hour. The mean describes observed poll rates and does not estimate traffic volume during gaps.

Use GET `/{id}/interfaces/{index}/hourly` for the latest 24 hourly buckets or set the exclusive `end_ms` bound to read another UTC day. Hourly rows expire according to `NOCTOWER_RETENTION_AGG_DAYS`. The API enforces the same tenant read permission as raw samples.

## Agent identification

The numeric sysObjectID is matched on the exact private enterprise number for Cisco, Hewlett-Packard, Huawei, Juniper, Net-SNMP, Aruba, MikroTik, Ubiquiti and Hewlett Packard Enterprise. This label identifies the registered enterprise. Chassis manufacturer and model come from ENTITY-MIB when the hardware supplies them. Every listed family currently uses the standard MIB collector. Proprietary vendor metrics and physical model certification remain open. [IANA enterprise registry](https://www.iana.org/assignments/enterprise-numbers/)

Interface inventory includes IP-MIB address rows where accessible. The topology view uses LLDP-MIB and CISCO-CDP-MIB neighbor advertisements and joins CDP ifIndex to the same poll. [Inventory and topology](topology.md)

## Syslog and traps

NocTower can receive syslog (RFC 3164 and RFC 5424 over UDP) and SNMPv1/v2c traps from enrolled devices. Turn the
listeners on with `NOCTOWER_SYSLOG_ADDR` and `NOCTOWER_TRAP_ADDR` ([configuration](configuration.md#syslog-and-snmp-traps)),
point the devices at them, and read the messages under **Monitor → Logs and traps** or `GET /api/v1/device-events`.

What is kept:

- Only packets whose source address is an enrolled SNMP device that is still inside its tenant's target scope.
  Everything else is dropped and counted. When an address is enrolled in more than one tenant, a trap goes to the
  device whose community it carries, and syslog goes to the oldest enrolment; both are counted in
  `noctower_device_events_tenant_conflicts_total`. Changes to enrolment or scope apply within 30 seconds.
- Traps must carry the device's stored v2c community. SNMPv3 traps, informs and traps for devices enrolled with v3
  are dropped; v3 trap support is not built yet.
- Each source can send 100 syslog messages and 100 traps a second (bursts of 200 each); the rest are dropped. Traps
  with a wrong community don't count against the limit. Messages are cut to 2,048 bytes,
  traps keep at most 32 variables of 256 characters, and control and invisible formatting characters are removed.
- Events follow `NOCTOWER_RETENTION_RAW_DAYS`, with at most 100,000 per tenant. Over that, the oldest are removed from
  the devices with the most events first, so one noisy device can't push out the others' history. Removing a
  device removes its events.

The receive time is stored, not the time in the message, because device clocks are often wrong. Syslog has no
authentication, so anyone who can send UDP from a device's address can add messages for it; keep the listeners on a
management network. Messages don't open incidents or trigger alert rules yet. Drop and storage counters are in
`/metrics` as `noctower_device_events_*`.


## SNMPv3 traps and syslog/trap alert rules

The UDP trap receiver (`NOCTOWER_TRAP_ADDR`) accepts SNMPv1, SNMPv2c (matching the enrolled device's community), and
SNMPv3 `authPriv` traps (SHA-256 authentication + AES privacy, using the enrolled device's existing AES-256-GCM sealed
USM credentials). Packets with wrong credentials, downgraded security levels (`noAuthNoPriv` / `authNoPriv`), or
unenrolled source addresses are dropped and counted.

Under **Monitor -> Logs and traps** (or `/api/v1/devlog-rules`), create alert rules matching incoming syslog messages
and/or SNMP traps by:

- `kind`: `any`, `syslog`, or `trap`
- `max_severity`: `0` (Emergency) through `7` (Debug)
- `device_id` or case-insensitive `host_pattern` substring match on source IP or device name
- `message_regex`: Go RE2 pattern matched against message text and trap varbinds (`OID=value`)

Matched events open deduplicated incidents with `snmp_device_id` set, feeding directly into maintenance windows,
topology-based alert correlation, notification channels, ticket integrations, and escalation policies.
