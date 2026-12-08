# syntax=docker/dockerfile:1
# NexusNOC: one static Go binary with the web UI embedded.
# Base images are pinned by digest; Dependabot/Renovate can bump them.

FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund --ignore-scripts
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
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
ARG VERSION=0.2.0
ARG COMMIT=unknown
ARG DATE=unknown
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
      -ldflags "-s -w -X github.com/mansgaming712-hue/nexusnoc/internal/version.Version=${VERSION} \
      -X github.com/mansgaming712-hue/nexusnoc/internal/version.Commit=${COMMIT} \
      -X github.com/mansgaming712-hue/nexusnoc/internal/version.Date=${DATE}" \
      -tags timetzdata -o /out/nexusnoc ./cmd/nexusnoc \
 && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -ldflags "-s -w" -o /out/setcap ./tools/setcap

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS restricted
# No package downloads here: CA certificates come with the base image, time zone
# data is compiled into the binary, and a tiny helper grants CAP_NET_RAW (for
# ICMP ping and MTR) to the binary and is then removed.
COPY --from=build /out/nexusnoc /usr/local/bin/nexusnoc
RUN addgroup -S -g 10001 nexusnoc && adduser -S -D -H -u 10001 -G nexusnoc nexusnoc \
 && mkdir -p /data && chown 10001:10001 /data && chmod 700 /data
USER 10001:10001
ENV NEXUSNOC_ADDR=:8080 NEXUSNOC_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 CMD ["nexusnoc", "healthcheck"]
ENTRYPOINT ["nexusnoc"]
CMD ["serve"]
LABEL org.opencontainers.image.title="NexusNOC" \
      org.opencontainers.image.description="Open-source network observability: continuous MTR, latency, loss, HTTP/TLS/DNS checks, alerting and incidents" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/mansgaming712-hue/nexusnoc"


FROM restricted AS standard
USER root
COPY --from=build /out/setcap /tmp/setcap
RUN /tmp/setcap /usr/local/bin/nexusnoc && rm /tmp/setcap
USER 10001:10001
