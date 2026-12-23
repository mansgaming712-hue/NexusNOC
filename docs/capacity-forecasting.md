# Capacity forecasting

NocTower forecasts when interface bandwidth, CPU, memory, and disk utilization will reach **80%** and **100%** using
plain statistical linear regression with optional weekly seasonality — **no AI or ML models**.

## How it works

1. Real measured samples are read from `snmp_interface_samples` (hourly max of inbound/outbound utilization %) and
   `snmp_health_samples` (CPU, RAM pools, and fixed-disk storage pools collected via Host-Resources MIB).
2. Missing periods are never fabricated or filled with zeros. If a resource has fewer than 12 samples, spans less than
   24 hours, or has under 15% hourly bucket coverage, NocTower honestly reports `"not enough data"`.
3. Ordinary least squares (OLS) fits the linear slope (`% / day`). When at least 7 days of history spanning 4+ distinct
   days of the week exist, weekday residuals are extracted and re-fitted so weekly peaks are reflected in the crossing
   estimate.

## Viewing and alerting

- **Device page:** `GET /api/v1/snmp/devices/{id}/forecast` renders on every SNMP device page.
- **Capacity report:** `GET /api/v1/reports/capacity` (JSON, `?format=csv`, and `?format=pdf`) on the Reports page.
- **Forecast alerts:** `/api/v1/capacity-rules` opens deduplicated incidents when any matching resource is projected to
  cross `threshold_pct` within `horizon_days`.
