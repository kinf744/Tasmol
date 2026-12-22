#!/bin/bash
# VPN App - official tunnel binaries for armv7 (armeabi-v7a)
#
# Sources (verified):
#   xray    : XTLS/Xray-core v26.10.31  -> Xray-linux-arm32-v7a.zip
#   zivpn   : uz_core client (jniLibs/armeabi-v7a/libuz_core.so of the
#             reference app) -> installed as "zivpn", invoked as
#             zivpn -s <obfs> --config '<inline-json>'
#   slowdns : dnstt-client built from OutlineFoundation/dnstt (no upstream
#             armv7 release exists) - built by CI, stored in bin/armv7/
#   ssh     : Termux package (pkg install openssh)
#
# Priority: repository bundle (bin/armv7/) first, official URLs as fallback.
# The app resolves binaries via App.BinDir, so installing the repo bundle
# next to the vpn-app binary (or in $PREFIX/bin) is enough.

set -e

REPO_BIN_DIR="$(cd "$(dirname "$0")/../bin/armv7" && pwd)"
BIN_DIR="${1:-/data/data/com.termux/files/usr/bin}"
TMP_DIR="/tmp/vpn-binaries"
mkdir -p "$TMP_DIR" "$BIN_DIR"

echo "=== VPN App tunnel binaries (armv7) ==="
echo "Repo bundle : $REPO_BIN_DIR"
echo "Install dir : $BIN_DIR"

install_from_repo() {
    local name="$1"
    if [ -f "$REPO_BIN_DIR/$name" ]; then
        cp "$REPO_BIN_DIR/$name" "$BIN_DIR/$name"
        chmod +x "$BIN_DIR/$name"
        echo "  [repo] $name -> $BIN_DIR/$name"
        return 0
    fi
    return 1
}

# 1. SSH - Termux package manager
echo "[1/4] SSH client (Termux package)..."
if command -v pkg >/dev/null 2>&1; then
    pkg update -y && pkg install -y openssh
else
    echo "  pkg not found, skipping (ssh must be on PATH)"
fi

# 2. Xray v26.10.31
echo "[2/4] Xray v26.10.31..."
if ! install_from_repo xray; then
    cd "$TMP_DIR"
    wget -q "https://github.com/XTLS/Xray-core/releases/download/v26.10.31/Xray-linux-arm32-v7a.zip" -O xray.zip
    unzip -o xray.zip xray
    chmod +x xray
    cp xray "$BIN_DIR/xray"
    echo "  [url] xray -> $BIN_DIR/xray"
fi
# geoip.dat/geosite.dat non installés: aucune règle geo n'est générée.

# 3. Zivpn UDP client (uz_core, ARM 32-bit)
echo "[3/4] Zivpn (uz_core)..."
if ! install_from_repo zivpn; then
    cd "$TMP_DIR"
    wget -q "https://raw.githubusercontent.com/kinf744/Forot/main/android/app/src/main/jniLibs/armeabi-v7a/libuz_core.so" -O zivpn
    chmod +x zivpn
    cp zivpn "$BIN_DIR/zivpn"
    echo "  [url] zivpn -> $BIN_DIR/zivpn"
fi

# 4b. Hysteria client (armv7, bundle dépôt)
echo "[4b/6] Hysteria (client)..."
if ! install_from_repo hysteria; then
    echo "  hysteria absent du bundle repo (bin/armv7/hysteria)"
fi

# 4c. Utunnel UDP client (armv7, bundle dépôt)
echo "[4c/6] Utunnel (client)..."
if ! install_from_repo utunnel; then
    echo "  utunnel absent du bundle repo (bin/armv7/utunnel)"
    # Fallback: download from GitHub release
    cd "$TMP_DIR"
    wget -q "https://github.com/kinf744/Tasmol/releases/download/v1.0.0-utunnel/utunnel-client-armv7" -O utunnel 2>/dev/null || true
    if [ -f utunnel ]; then
        chmod +x utunnel
        cp utunnel "$BIN_DIR/utunnel"
        echo "  [url] utunnel -> $BIN_DIR/utunnel"
    else
        echo "  WARNING: could not download utunnel"
    fi
fi

# 5. SlowDNS (dnstt-client, armv7)
echo "[5/6] SlowDNS (dnstt-client)..."
if ! install_from_repo slowdns; then
    echo "  No prebuilt armv7 slowdns in repo."
    echo "  It is built by CI from OutlineFoundation/dnstt into bin/armv7/slowdns."
    if command -v go >/dev/null 2>&1; then
        echo "  Go found - building dnstt-client for armv7..."
        cd "$TMP_DIR"
        rm -rf dnstt && git clone --depth 1 https://github.com/OutlineFoundation/dnstt.git
        cd dnstt
        GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build -ldflags="-s -w" -o "$BIN_DIR/slowdns" ./dnstt-client
        chmod +x "$BIN_DIR/slowdns"
        echo "  [src] slowdns -> $BIN_DIR/slowdns"
    else
        echo "  ERROR: install Go (pkg install golang) or use the repo bundle."
        exit 1
    fi
fi

# Verification
echo ""
echo "=== Verification ==="
file "$BIN_DIR/xray" "$BIN_DIR/zivpn" "$BIN_DIR/slowdns" "$BIN_DIR/hysteria" "$BIN_DIR/utunnel" 2>/dev/null || true
command -v ssh && ssh -V 2>&1 | head -1 || echo "ssh: MISSING from PATH"
"$BIN_DIR/xray" version 2>&1 | head -2 || true
"$BIN_DIR/utunnel" --help 2>&1 | head -3 || true
echo ""
echo "=== Done. Binaries in $BIN_DIR ==="
echo "Point App.BinDir to this directory (or $HOME/bin) in config.yaml."
