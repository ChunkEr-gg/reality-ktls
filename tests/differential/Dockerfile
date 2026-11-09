# Differential Vision harness: reality-ktls versus official Xray-core.
#
# Builds the server under test, installs Xray-core v26.10.31 (the reference
# release), and provides the capture and analysis tooling.
FROM rust:1.99-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
        pkg-config libssl-dev tcpdump iproute2 procps curl unzip ca-certificates \
        python3 nginx \
        openssl netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

# Pin the reference release. The Go module proxy has no v1.261031.x, so the
# GitHub release archive is the only source for this version.
ARG XRAY_VERSION=v26.10.31
ARG XRAY_ASSET=Xray-linux-arm64-v8a.zip
RUN mkdir -p /opt/xray \
    && curl -sSL -o /tmp/xray.zip \
        "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${XRAY_ASSET}" \
    && unzip -q /tmp/xray.zip -d /opt/xray \
    && chmod +x /opt/xray/xray \
    && rm /tmp/xray.zip \
    && /opt/xray/xray version | head -1

WORKDIR /w
