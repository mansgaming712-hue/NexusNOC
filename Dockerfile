# syntax=docker/dockerfile:1
# NocTower: one static Go binary with the web UI embedded.
# Base images are pinned by digest; Dependabot/Renovate can bump them.

FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund --ignore-scripts
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.26-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY tools ./tools
COPY web/embed.go ./web/embed.go
COPY --from=web /src/web/dist ./web/dist
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=0.3.0
ARG COMMIT=unknown
ARG DATE=unknown
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
      -ldflags "-s -w -X github.com/mansgaming712-hue/noctower/internal/version.Version=${VERSION} \
      -X github.com/mansgaming712-hue/noctower/internal/version.Commit=${COMMIT} \
      -X github.com/mansgaming712-hue/noctower/internal/version.Date=${DATE}" \
      -tags timetzdata -o /out/noctower ./cmd/noctower \
 && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -ldflags "-s -w" -o /out/setcap ./tools/setcap

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS restricted
# No package downloads here: CA certificates come with the base image, time zone
# data is compiled into the binary, and a tiny helper grants CAP_NET_RAW (for
# ICMP ping and MTR) to the binary and is then removed.
COPY --from=build /out/noctower /usr/local/bin/noctower
RUN addgroup -S -g 10001 noctower && adduser -S -D -H -u 10001 -G noctower noctower \
 && mkdir -p /data && chown 10001:10001 /data && chmod 700 /data
USER 10001:10001
ENV NOCTOWER_ADDR=:8080 NOCTOWER_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 CMD ["noctower", "healthcheck"]
ENTRYPOINT ["noctower"]
CMD ["serve"]
LABEL org.opencontainers.image.title="NocTower" \
      org.opencontainers.image.description="Open-source network observability: continuous MTR, latency, loss, HTTP/TLS/DNS checks, alerting and incidents" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/mansgaming712-hue/NocTower"


FROM restricted AS standard
USER root
COPY --from=build /out/setcap /tmp/setcap
RUN /tmp/setcap /usr/local/bin/noctower && rm /tmp/setcap
USER 10001:10001
