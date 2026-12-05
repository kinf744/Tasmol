#!/usr/bin/env python3
"""Génère le Dockerfile et le .dockerignore pour le build Docker de Borum VPN (Tasmol)."""
from pathlib import Path

DOCKERFILE = """\
# syntax=docker/dockerfile:1
FROM golang:1.23-bookworm AS builder
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /bin/vpn-app ./cmd/vpn-app

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /bin/vpn-app /bin/vpn-app
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
EXPOSE 8080
ENTRYPOINT ["/bin/vpn-app"]
"""

DOCKERIGNORE = """\
.git
.github
android
web
*.md
*.log
.env
.DS_Store
__pycache__
*.pyc
build_kighmu.py
Dockerfile
.dockerignore
"""

def main():
    Path("Dockerfile").write_text(DOCKERFILE)
    Path(".dockerignore").write_text(DOCKERIGNORE)
    print("Dockerfile et .dockerignore generes.")

if __name__ == "__main__":
    main()
