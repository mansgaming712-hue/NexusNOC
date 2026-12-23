# Scheduled PDF reports

NocTower generates real server-side PDF 1.4 reports for both SLA availability and ISP evidence reports with zero
external dependencies.

## On-demand PDF downloads

- `GET /api/v1/reports/sla?from=<ms>&to=<ms>&format=pdf`
- `GET /api/v1/reports/isp?monitor_id=<id>&from=<ms>&to=<ms>&format=pdf`

Reports show measured availability, coverage, gaps as unavailable, worst loss buckets, incidents, MTR route changes,
and explicit limitations.

## Scheduled email delivery

Under **Monitor -> SLA & ISP reports** (or `/api/v1/report-schedules`), create daily, weekly, or monthly report
schedules. Each schedule attaches the generated PDF to an email sent either through an existing email notification
channel or through dedicated SMTP settings stored encrypted with AES-256-GCM (write-only, never returned by the API).
All outbound SMTP connections go through the tenant's destination policy (SSRF protection) and use hybrid post-quantum
TLS when negotiating STARTTLS/TLS.
