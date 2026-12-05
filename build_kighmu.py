#!/usr/bin/env python3
"""Génère le Dockerfile et l'entrypoint.sh pour le build Docker de l'app Borum VPN (Tasmol)."""
from pathlib import Path

DOCKERFILE = """\
# syntax=docker/dockerfile:1
FROM golang:1.23-bookworm AS builder
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends gcc ca-certificates && rm -rf /var/lib/apt/lists/*
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /bin/vpn-app ./cmd/vpn-app

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /
COPY --from=builder /bin/vpn-app /bin/vpn-app
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
EXPOSE 8080
ENTRYPOINT ["/bin/vpn-app"]
"""

ENTRYPOINT = """\
#!/bin/sh
set -eu
exec /bin/vpn-app "$@"
"""

def main():
    Path("Dockerfile").write_text(DOCKERFILE)
    Path("entrypoint.sh").write_text(ENTRYPOINT)
    print("Dockerfile et entrypoint.sh generes.")

if __name__ == "__main__":
    main()
