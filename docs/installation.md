# Installation

## Docker Compose (recommended)

```bash
git clone https://github.com/mansgaming712-hue/noctower.git
cd noctower
docker compose up -d --build
docker compose ps          # wait for "healthy"
```

Open <http://localhost:8080> and create the super admin. The first-run setup is accepted only once; after that the
setup endpoint refuses. Setup must be opened through localhost, the server's IP address or the `NOCTOWER_PUBLIC_URL`
host; any other DNS name is refused, so a DNS rebinding page can't run it.

What the Compose file sets up:

- Port 8080 bound to `127.0.0.1` only.
- Read-only root filesystem, `/tmp` as a 16 MB tmpfs, all capabilities dropped except `NET_RAW` (for ICMP and MTR).
- A named volume `noctower-data` for the database and the generated secret key.
- Log rotation at 10 MB, three files.

Without a certificate, NocTower serves plain HTTP. Before exposing it beyond the host, pick one of the two TLS setups
below.

### Native hybrid post-quantum HTTPS

Give NocTower a certificate and key (`NOCTOWER_TLS_CERT_FILE` and `NOCTOWER_TLS_KEY_FILE`, with an `https`
`NOCTOWER_PUBLIC_URL`). The binary then serves HTTPS itself and accepts only TLS 1.3 with X25519MLKEM768; classical-only
clients are refused. Compose and Helm instructions are in [post-quantum-tls.md](post-quantum-tls.md).

### Behind a reverse proxy

Without a certificate, expose NocTower only through a TLS proxy. Configure the proxy to offer X25519MLKEM768 (see
[post-quantum-tls.md](post-quantum-tls.md#behind-a-reverse-proxy)). Example for Caddy:

```
noc.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Then set, for example in a `.env` file next to the Compose file (never commit it):

```
NOCTOWER_PUBLIC_URL=https://noc.example.com
```

With an `https` public URL, session cookies get the `Secure` flag and the server checks the `Origin` of writes against
it. If the proxy forwards the client address, list the proxy in `NOCTOWER_TRUSTED_PROXIES` so rate limits and the audit
log see the real client; otherwise `X-Forwarded-For` is ignored.

### Demo

```bash
docker compose --profile demo up -d --build
docker compose logs demo | grep -i password
```

The demo listens on <http://localhost:8081>, signs in as `demo@noctower.local`, and is labelled as a demo on every page.
Its data is simulated by a lab on loopback inside the container; it is never mixed with a real instance's data.

## Binary

Release archives contain one static binary per platform, plus `SHA256SUMS` and a CycloneDX SBOM. Verify, then run:

```bash
sha256sum -c SHA256SUMS --ignore-missing
tar xzf noctower_0.3.0_linux_amd64.tar.gz
sudo setcap cap_net_raw+ep noctower_0.3.0_linux_amd64/noctower   # only for ICMP and MTR
NOCTOWER_DATA_DIR=/var/lib/noctower ./noctower_0.3.0_linux_amd64/noctower serve
```

A minimal systemd unit:

```ini
[Unit]
Description=NocTower
After=network-online.target

[Service]
ExecStart=/usr/local/bin/noctower serve
Environment=NOCTOWER_ADDR=127.0.0.1:8080
Environment=NOCTOWER_DATA_DIR=/var/lib/noctower
DynamicUser=yes
StateDirectory=noctower
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

The systemd unit above hasn't been tested by the maintainers yet; treat it as a starting point.

## From source

```bash
make build      # needs Go 1.26.12+ and Node.js 22
./bin/noctower serve
```

## Upgrading

Back up the data volume, then pull and rebuild; migrations run on start. See [upgrading.md](upgrading.md) for the
binary path, what has been tested and version-specific notes.

## Forgotten password

```bash
docker compose exec -e NOCTOWER_NEW_PASSWORD='a new long passphrase' noctower \
  noctower reset-password -email you@example.com
```

The new password must meet the same policy as in the UI. All of that user's sessions are revoked.

## Kubernetes and Helm

Build an image from the intended revision, provide an existing Secret and install one instance with a persistent volume. The chart controls raw ICMP privileges and network access. [Deployment and backup](kubernetes.md)
