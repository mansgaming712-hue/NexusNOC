# Hybrid post-quantum HTTPS

The native HTTPS listener can require TLS 1.3 and X25519MLKEM768 for every new connection to the dashboard, API, status pages and metrics. X25519 and ML-KEM-768 contribute to the shared secret. The TLS record layer encrypts application traffic. Session tickets are disabled in this mode. Clients must support the hybrid group. [ML-KEM specification](https://csrc.nist.gov/pubs/fips/203/final)

## Single binary

Supply a certificate chain for the public DNS name, its matching private key, and the URL users visit. Restrict the private key to the service account. Restart the process after replacing the certificate or key.

```sh
export NEXUSNOC_PUBLIC_URL=https://noc.example.net:8443
export NEXUSNOC_ADDR=:8443
export NEXUSNOC_TLS_MODE=hybrid-required
export NEXUSNOC_TLS_CERT_FILE=/etc/nexusnoc/tls/tls.crt
export NEXUSNOC_TLS_KEY_FILE=/etc/nexusnoc/tls/tls.key
nexusnoc serve
```

For a private CA, set `NEXUSNOC_TLS_CA_FILE` to the trusted CA bundle for the health client. Run `nexusnoc readinesscheck` with the same environment. It connects to the local listener, validates the certificate against the public hostname and verifies HTTP 200. Browsers and API clients also need to trust the issuer. An unset TLS mode retains the HTTP listener used by existing installations.

## Docker Compose

Set `NEXUSNOC_TLS_DIR` to the absolute certificate directory containing `tls.crt` (full chain) and `tls.key`. The container runs as UID/GID 10001 and needs read access to both files. Set `NEXUSNOC_PUBLIC_URL` to the external HTTPS URL. If using a private CA, place `ca.crt` in that directory and set `NEXUSNOC_TLS_CA_FILE=/run/nexusnoc-tls/ca.crt`.

```sh
docker compose -f docker-compose.yml -f deploy/compose/hybrid-tls.yaml up -d --build nexusnoc
```

The default published socket is loopback port 8080. Use TCP passthrough for an external load balancer to preserve the client-to-NexusNOC handshake. If a proxy terminates HTTPS, the browser negotiates with the proxy. Check each TLS leg independently.

## Helm

Create a Secret in the release namespace with keys `tls.crt` and `tls.key`. For a private CA, include `ca.crt` in that Secret and set `hybridTLS.privateCA=true`. Install or upgrade with your existing chart settings plus `--set hybridTLS.existingSecret=noc-web-tls --set-string publicURL=https://noc.example.net`. Restart the deployment after rotating the key pair. The chart uses the native verifying probes when hybrid TLS is enabled.

## Verify the endpoint

With an OpenSSL client supporting the named group, inspect the negotiated group and certificate verification result.

```sh
openssl s_client -connect noc.example.net:443 -servername noc.example.net \
  -verify_hostname noc.example.net -verify_return_error -tls1_3 \
  -groups X25519MLKEM768 </dev/null
```

Repeat with `-groups X25519`. The strict listener must reject that handshake. The Go integration test creates an isolated certificate and database, opens a secure session, checks the negotiated group and reuses the session after restarting the server. Run `go test -v ./cmd/nexusnoc -run TestHybridLoginSurvivesRestart`.

This setting protects inbound key exchange. Certificate authentication uses the supplied certificate's signature algorithm. Stored device secrets use AES-256-GCM. SNMPv3 authPriv protects the device link separately. SNMPv2c sends the community string in cleartext. Outbound monitoring and provider connections use their respective protocols.
