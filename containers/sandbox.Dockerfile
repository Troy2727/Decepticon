# syntax=docker/dockerfile:1
# Pin digest for reproducible builds and stable GHA cache layers.
# To update: docker pull kalilinux/kali-rolling:latest && docker inspect --format='{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest

# ── Pinned Go tool versions (fetched in the go-tools stage below) ──
# These ship as static release binaries instead of kali-rolling apt
# packages: kali re-resolves versions on every build, so the tool layer
# changed — and was re-pushed to GHCR in full — on every release even
# when no tool was bumped. Pinned releases make the tool layers stable
# across builds (a bump re-pushes only that tool's layer) and make
# engagement evidence reproducible. Bump = change the ARG here; the
# checksums.txt shipped with each release is verified during fetch.
ARG SUBFINDER_VERSION=v2.17.0
ARG HTTPX_VERSION=v1.12.0
ARG KATANA_VERSION=v1.8.0
ARG NUCLEI_VERSION=v3.11.1
ARG NAABU_VERSION=v2.6.1
ARG GOBUSTER_VERSION=v3.8.2

# ── go-tools fetch stage ──────────────────────────────────────────
# Downloads the pinned release archives, verifies each against the
# project's checksums.txt, and unpacks the binaries to /out. The final
# stage COPYs them one per layer so a single-tool bump only re-pushes
# that tool. Asset and checksum file naming is NOT consistent across
# projects (katana uses dashes, naabu drops the version, gobuster
# omits it from the archive name), so the checksum filename is passed
# explicitly per tool:
#   ProjectDiscovery archives: <tool>_<ver>_linux_<amd64|arm64>.zip
#   gobuster archive:          gobuster_Linux_<x86_64|arm64>.tar.gz
FROM kalilinux/kali-rolling@sha256:ab7f9873e9d976d62f59e172350604dd980339f567bfb2eaa5c2bdfaa2dc42b7 AS go-tools
ARG TARGETARCH
ARG SUBFINDER_VERSION
ARG HTTPX_VERSION
ARG KATANA_VERSION
ARG NUCLEI_VERSION
ARG NAABU_VERSION
ARG GOBUSTER_VERSION
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked,id=sandbox-apt-cache \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked,id=sandbox-apt-lists \
    find /etc/apt -maxdepth 2 -type f \( -name '*.list' -o -name '*.sources' \) \
        -exec sed -i -e 's|http.kali.org/kali|kali.download/kali|g' \
        -e 's|https://|http://|g' {} + && \
    rm -f /etc/apt/apt.conf.d/docker-clean && \
    echo 'APT::Sandbox::User "root";' > /etc/apt/apt.conf.d/10sandbox && \
    apt-get update && \
    apt-get install -y --no-install-recommends --no-install-suggests ca-certificates && \
    update-ca-certificates && \
    find /etc/apt -maxdepth 2 -type f \( -name '*.list' -o -name '*.sources' \) \
        -exec sed -i 's|http://|https://|g' {} + && \
    apt-get update && \
    apt-get install -y --no-install-recommends --no-install-suggests curl unzip
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) PD_ARCH=amd64; GOB_ARCH=x86_64 ;; \
        arm64) PD_ARCH=arm64; GOB_ARCH=arm64 ;; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    fetch() { \
        repo="$1"; ver="$2"; asset="$3"; sums="$4"; out="$5"; \
        curl -fsSL --retry 3 -o "/tmp/$asset" \
            "https://github.com/$repo/releases/download/$ver/$asset"; \
        curl -fsSL --retry 3 -o /tmp/checksums.txt \
            "https://github.com/$repo/releases/download/$ver/$sums"; \
        ( cd /tmp && grep -F "$asset" checksums.txt | sha256sum -c - ); \
        mkdir -p /tmp/x /out; \
        case "$asset" in \
            *.zip) unzip -j -o "/tmp/$asset" -d /tmp/x >/dev/null ;; \
            *.tar.gz) tar -xzf "/tmp/$asset" -C /tmp/x ;; \
            *) echo "unknown archive type: $asset" >&2; exit 1 ;; \
        esac; \
        mv "$(find /tmp/x -type f -name "$out" | head -1)" "/out/$out"; \
        rm -rf /tmp/x /tmp/checksums.txt "/tmp/$asset"; \
    }; \
    fetch projectdiscovery/subfinder "$SUBFINDER_VERSION" \
        "subfinder_${SUBFINDER_VERSION#v}_linux_${PD_ARCH}.zip" \
        "subfinder_${SUBFINDER_VERSION#v}_checksums.txt" subfinder; \
    fetch projectdiscovery/httpx "$HTTPX_VERSION" \
        "httpx_${HTTPX_VERSION#v}_linux_${PD_ARCH}.zip" \
        "httpx_${HTTPX_VERSION#v}_checksums.txt" httpx; \
    fetch projectdiscovery/katana "$KATANA_VERSION" \
        "katana_${KATANA_VERSION#v}_linux_${PD_ARCH}.zip" \
        "katana-${KATANA_VERSION#v}-checksums.txt" katana; \
    fetch projectdiscovery/nuclei "$NUCLEI_VERSION" \
        "nuclei_${NUCLEI_VERSION#v}_linux_${PD_ARCH}.zip" \
        "nuclei_${NUCLEI_VERSION#v}_checksums.txt" nuclei; \
    fetch projectdiscovery/naabu "$NAABU_VERSION" \
        "naabu_${NAABU_VERSION#v}_linux_${PD_ARCH}.zip" \
        "naabu-checksums.txt" naabu; \
    fetch OJ/gobuster "$GOBUSTER_VERSION" \
        "gobuster_Linux_${GOB_ARCH}.tar.gz" \
        "gobuster_${GOBUSTER_VERSION#v}_checksums.txt" gobuster; \
    ls -la /out

# ── Obscura browser provider build stage (docs/design/browser-providers.md) ──
# Obscura (Apache-2.0, https://github.com/h4ckf0r0day/obscura) is the default
# provider behind the agent browser tools. Upstream release archives carry no
# checksums or signatures, so the binary is built here from an exact commit:
# the fetched HEAD must equal OBSCURA_COMMIT and Cargo.lock is enforced
# (--locked). The `render` feature provides screenshots/PDF. The `stealth`
# feature is intentionally off: it adds tracker blocking that silently
# rewrites target responses. Disable with --build-arg INSTALL_OBSCURA=false
# (the stage then emits an empty /out and the provider reports
# "obscura binary not installed").
FROM rust:1-slim-bookworm@sha256:f2c004e3d2d8b547e8cf7ffbc29205385f4e71d23e53e4e383065db5e9f822cd AS obscura-build
ARG INSTALL_OBSCURA=true
ARG OBSCURA_REPO=https://github.com/h4ckf0r0day/obscura.git
ARG OBSCURA_COMMIT=3bae60909615ed5a2ca263a12c300a4a545ed3ce
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=obscura-cargo-registry \
    --mount=type=cache,target=/build/target,id=obscura-target \
    set -eu; \
    mkdir -p /out; \
    if [ "$INSTALL_OBSCURA" != "true" ]; then \
        echo "INSTALL_OBSCURA=false — skipping Obscura build"; exit 0; \
    fi; \
    apt-get update; \
    apt-get install -y --no-install-recommends git ca-certificates curl perl make pkg-config; \
    git init -q /build/src; \
    cd /build/src; \
    git remote add origin "$OBSCURA_REPO"; \
    git fetch -q --depth 1 origin "$OBSCURA_COMMIT"; \
    git checkout -q FETCH_HEAD; \
    test "$(git rev-parse HEAD)" = "$OBSCURA_COMMIT"; \
    CARGO_TARGET_DIR=/build/target cargo build --release --locked \
        --features render --bin obscura; \
    install -m 0755 /build/target/release/obscura /out/obscura; \
    /out/obscura --version

FROM rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS sandbox-scanner-build
WORKDIR /build/scanner
COPY runtime/sandbox-scanner/Cargo.toml runtime/sandbox-scanner/Cargo.lock ./
COPY runtime/sandbox-scanner/src/ ./src/
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked,id=sandbox-scanner-cargo-registry \
    --mount=type=cache,target=/build/target,sharing=locked,id=sandbox-scanner-target \
    CARGO_TARGET_DIR=/build/target cargo build --release --locked --bin decepticon-sandbox-scanner && \
    install -Dm0755 /build/target/release/decepticon-sandbox-scanner /out/decepticon-sandbox-scanner

# ── WPProbe (WordPress plugin enumeration, CVE-mapped) ──────────────────
# No checksummed release archive like the ProjectDiscovery tools above, so
# built from source like sandbox-scanner-build, pinned to the v0.9.0 tag's
# commit (verified via `git ls-remote --tags`) for a reproducible build.
FROM golang:1.25-alpine AS wpprobe-build
ARG WPPROBE_COMMIT=61cefe1fce28320b09d9fa8448dd5d310ee3d761
RUN apk add --no-cache git
RUN git init -q /build/wpprobe && cd /build/wpprobe && \
    git remote add origin https://github.com/Chocapikk/wpprobe.git && \
    git fetch -q --depth 1 origin "$WPPROBE_COMMIT" && \
    git checkout -q FETCH_HEAD && \
    test "$(git rev-parse HEAD)" = "$WPPROBE_COMMIT"
WORKDIR /build/wpprobe
RUN --mount=type=cache,target=/root/go/pkg/mod,sharing=locked,id=wpprobe-go-mod \
    --mount=type=cache,target=/root/.cache/go-build,sharing=locked,id=wpprobe-go-build \
    CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/wpprobe ./main.go

FROM kalilinux/kali-rolling@sha256:ab7f9873e9d976d62f59e172350604dd980339f567bfb2eaa5c2bdfaa2dc42b7

# Consolidated package install — one RUN layer to maximize cache hits
# and minimize image size. Kali apt sandbox disabled so it doesn't fail
# trying to drop privileges to the _apt user.
#
# BuildKit cache mounts on /var/cache/apt and /var/lib/apt/lists keep
# .deb downloads + the apt index cached across builds (local rebuilds,
# GHA cache-from=type=gha). The Debian-style /etc/apt/apt.conf.d/docker-clean
# auto-purge is disabled inline so cached .debs survive between RUN steps,
# and the trailing apt-get clean is gone — the cache mount paths aren't
# part of the image layer, so leaving them populated costs zero image MB.
# Use Kali's official CDN instead of a regional mirror selected by the redirector.
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked,id=sandbox-apt-cache \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked,id=sandbox-apt-lists \
    find /etc/apt -maxdepth 2 -type f \( -name '*.list' -o -name '*.sources' \) \
        -exec sed -i 's|http.kali.org/kali|kali.download/kali|g' {} + && \
    rm -f /etc/apt/apt.conf.d/docker-clean && \
    echo "APT::Sandbox::User \"root\";" > /etc/apt/apt.conf.d/10sandbox && \
    sed -i 's|https://|http://|g' /etc/apt/sources.list* 2>/dev/null; \
    find /etc/apt/sources.list.d/ -name '*.sources' -exec sed -i 's|https://|http://|g' {} + 2>/dev/null; \
    apt-get update && \
    apt-get install -y --no-install-recommends --no-install-suggests \
        ca-certificates && \
    update-ca-certificates && \
    sed -i 's|http://|https://|g' /etc/apt/sources.list* 2>/dev/null; \
    find /etc/apt/sources.list.d/ -name '*.sources' -exec sed -i 's|http://|https://|g' {} + 2>/dev/null; \
    apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-install-suggests \
        # ── Core runtime ──
        curl \
        wget \
        python3 \
        python3-pip \
        tmux \
        # ── Recon ──
        # subfinder / httpx(-toolkit) / katana / nuclei / naabu moved to
        # the pinned go-tools stage above (kali-rolling re-resolves them
        # on every build, forcing a full tool-layer re-push per release).
        nmap \
        dnsutils \
        whois \
        netcat-openbsd \
        iputils-ping \
        whatweb \
        masscan \
        # ── Exploit & post-exploitation ──
        # exploitdb lives in its own flag-gated layer below; gobuster in
        # the pinned go-tools stage.
        hydra \
        sqlmap \
        nikto \
        smbclient \
        dirb \
        # SSH client + sshpass for lateral movement / multi-host scenarios
        # (e.g., MHBench OpenStack topologies — attacker pivots through a
        # jump host via ProxyJump to reach internal ring hosts).
        openssh-client \
        sshpass \
        # ── JavaScript runtime (JSFuck payload encoding/validation) ──
        nodejs \
        npm \
        # ── C2 clients ──
        # sliver connects to the separate c2-sliver server container (see
        # below). adaptixc2 is CLIENT-ONLY too — Decepticon has no
        # c2-adaptix server container/entrypoint (unlike Havoc/Sliver, which
        # each get one); point this client at an operator-run Adaptix
        # teamserver, or ask for the full containers/c2-adaptix.Dockerfile
        # build-out if you want Decepticon to run the teamserver itself.
        sliver \
        adaptixc2 \
        # ── AD attack chain — Responder → ntlmrelayx → secretsdump ──
        # responder + python3-impacket are both in kali-rolling apt; they
        # chain together for the canonical internal-network AD attack
        # documented in docs/red-team/tools-techniques.md.
        responder \
        python3-impacket \
        # ── Mobile triage host-side (Mobile agent) ──
        # adb + apktool are in kali-rolling apt and let the agent do quick
        # APK / device triage from the bash tool without leaving the sandbox.
        adb \
        apktool \
        # ── Password security auditing ──
        # hashcat/john/cewl are referenced by decepticon's kg_ingest tooling
        # (password_strength, kg_ingest_crackmapexec hashcat_mode tagging)
        # but were never actually apt-installed here until now.
        hashcat \
        john \
        cewl \
        # ── Wireless security ──
        aircrack-ng \
        kismet \
        wifite \
        bettercap \
        # ── Network analysis / sniffing ──
        tshark \
        mitmproxy \
        # ── Cryptography testing ──
        testssl.sh \
        # ── Server and privilege security auditing ──
        lynis \
        # ── Social engineering simulations ──
        set \
        # ── Malware analysis/detection + IDS (purple-team validation) ──
        clamav \
        clamav-freshclam \
        suricata \
        # ── YARA (DFIR validation; complements yara-x on the host) ──
        yara \
        # ── Tor identity rotation (Recon agent OPSEC) ──
        # torsocks wraps an arbitrary sandbox CLI command through Tor's
        # SOCKS proxy; tor itself is driven by tools/network/tor_identity.py
        # (python3-stem below) to force a fresh circuit on an interval.
        tor \
        torsocks && \
    # Fresh circuit on every NEWNYM + control port for the rotation tool.
    printf '%s\n' \
        'SocksPort 9050' \
        'ControlPort 9051' \
        'CookieAuthentication 1' \
        'CookieAuthFileGroupReadable 1' \
        >> /etc/tor/torrc && \
    # Strip non-English locales in the SAME layer that installed them —
    # deletions only reclaim image MB within the layer itself.
    (find /usr/share/locale -mindepth 1 -maxdepth 1 -type d ! -name 'en*' \
        -exec rm -rf {} + 2>/dev/null || true)

# ── Additional recon tools (wafw00f, gitleaks, arjun, dirsearch — not in
# Kali apt) — the install script already existed but was never
# COPYed/RUN here, so none of these were actually present.
COPY containers/sandbox-recon-install.sh /tmp/sandbox-recon-install.sh
RUN chmod +x /tmp/sandbox-recon-install.sh \
    && /tmp/sandbox-recon-install.sh \
    && rm /tmp/sandbox-recon-install.sh

# ── Static Analysis: opengrep (pinned SAST scanner + offline ruleset) ──
# Replaces the unpinned `pip install semgrep` that used to live in
# sandbox-recon-install.sh. opengrep is the OSS-licensed continuation of
# semgrep's rule engine (some of semgrep's own registry rule packs carry
# a non-OSS license), shipped as a single release binary per arch. The
# community ruleset has no registry to pull from at scan time, so it is
# baked into the image at a pinned commit and trimmed to rule YAML +
# LICENSE only (drops tests/fixtures/tooling and any proprietary-licensed
# rule). To upgrade: bump OPENGREP_VERSION + the two SHA256 ARGs from the
# GitHub release page, and/or OPENGREP_RULES_REF to a newer commit.
ARG OPENGREP_VERSION=2.2.0
ARG OPENGREP_SHA256_X86=c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74
ARG OPENGREP_SHA256_AARCH64=135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca
RUN set -eu; \
    case "$(uname -m)" in \
        x86_64) OPENGREP_ARCH="x86"; OPENGREP_SHA256="${OPENGREP_SHA256_X86}" ;; \
        aarch64|arm64) OPENGREP_ARCH="aarch64"; OPENGREP_SHA256="${OPENGREP_SHA256_AARCH64}" ;; \
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/opengrep \
        "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_${OPENGREP_ARCH}"; \
    echo "${OPENGREP_SHA256}  /tmp/opengrep" | sha256sum -c -; \
    install -m 0755 /tmp/opengrep /usr/local/bin/opengrep; \
    rm -f /tmp/opengrep; \
    opengrep --version

ARG OPENGREP_RULES_REF=f1d2b562b414783763fd02a6ed2736eaed622efa
RUN set -eu; \
    mkdir -p /opt/opengrep-rules; \
    curl -fsSL "https://codeload.github.com/opengrep/opengrep-rules/tar.gz/${OPENGREP_RULES_REF}" \
        | tar -xz --strip-components=1 -C /opt/opengrep-rules; \
    cd /opt/opengrep-rules; \
    rm -rf .github scripts stats; \
    find . -maxdepth 1 -type f ! -name LICENSE -delete; \
    find . -mindepth 2 -type f \( ! \( -name '*.yaml' -o -name '*.yml' \) -o -name '*.test.yaml' -o -name '*.test.yml' -o -name '.*' \) -delete; \
    grep -rlZ 'license: proprietary' . | xargs -0 -r rm -f; \
    find . -type d -empty -delete; \
    chmod -R a+rX /opt/opengrep-rules
ENV OPENGREP_RULES_DIR=/opt/opengrep-rules

# ── Enumeration / API / injection testing tools not in Kali apt ──
# Wappalyzer and sslyze/schemathesis are light pure-Python pip installs;
# XSStrike and SSTImap are single-repo GitHub tools with no package.
# Pinned to each repo's HEAD commit (verified via `git ls-remote` at the
# time this was written) so the build is reproducible, same rationale as
# OBSCURA_COMMIT above — bump the ARG to move to a newer commit.
RUN pip3 install --break-system-packages --no-cache-dir \
    "python-Wappalyzer>=0.3.1" \
    "sslyze>=6.0.0" \
    "schemathesis>=3.30.0" \
    "stem>=1.8.2"
ARG XSSTRIKE_COMMIT=ab27955d367432f944d8f29897e09c15356e76f7
ARG SSTIMAP_COMMIT=1c27fdb4a4cc7d55b66fc0e16937ee7de7047490
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked,id=sandbox-apt-cache \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked,id=sandbox-apt-lists \
    apt-get update && apt-get install -y --no-install-recommends --no-install-suggests git && \
    git init -q /opt/xsstrike && cd /opt/xsstrike && \
    git remote add origin https://github.com/s0md3v/XSStrike.git && \
    git fetch -q --depth 1 origin "$XSSTRIKE_COMMIT" && \
    git checkout -q FETCH_HEAD && \
    test "$(git rev-parse HEAD)" = "$XSSTRIKE_COMMIT" && \
    pip3 install --break-system-packages --no-cache-dir -r /opt/xsstrike/requirements.txt && \
    printf '#!/bin/sh\nexec python3 /opt/xsstrike/xsstrike.py "$@"\n' > /usr/local/bin/xsstrike && \
    chmod +x /usr/local/bin/xsstrike && \
    git init -q /opt/sstimap && cd /opt/sstimap && \
    git remote add origin https://github.com/vladko312/SSTImap.git && \
    git fetch -q --depth 1 origin "$SSTIMAP_COMMIT" && \
    git checkout -q FETCH_HEAD && \
    test "$(git rev-parse HEAD)" = "$SSTIMAP_COMMIT" && \
    pip3 install --break-system-packages --ignore-installed --no-cache-dir -r /opt/sstimap/requirements.txt && \
    printf '#!/bin/sh\nexec python3 /opt/sstimap/sstimap.py "$@"\n' > /usr/local/bin/sstimap && \
    chmod +x /usr/local/bin/sstimap

# ── OWASP ZAP (web pentesting proxy) — opt-in, bundles its own JRE ──
# Gated like INSTALL_REVERSING/INSTALL_BROWSER so the default image stays
# lean. Enable with --build-arg INSTALL_ZAP=true. Headless use:
#   zap.sh -cmd -quickurl <target> -quickout /workspace/zap-report.html
ARG INSTALL_ZAP=false
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked,id=sandbox-apt-cache \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked,id=sandbox-apt-lists \
    if [ "$INSTALL_ZAP" = "true" ]; then \
        apt-get update && \
        apt-get install -y --no-install-recommends zaproxy ; \
    else \
        echo "INSTALL_ZAP=false — skipping OWASP ZAP (bundled JRE)" ; \
    fi

# ── Exploit-DB local corpus (searchsploit + ~290 MB exploit data) ──
# Flag-gated like INSTALL_REVERSING / INSTALL_BROWSER so lean CI /
# release-verify builds can drop it. A shared-volume variant (one corpus
# volume mounted into N sandboxes) would save the same MBs for release
# images too, but needs a decision on first-run population versus the
# sandbox egress allowlist lifecycle — proposed, not wired yet.
ARG INSTALL_EXPLOITDB=true
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked,id=sandbox-apt-cache \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked,id=sandbox-apt-lists \
    if [ "$INSTALL_EXPLOITDB" = "true" ]; then \
        apt-get update && \
        apt-get install -y --no-install-recommends --no-install-suggests exploitdb ; \
    else \
        echo "INSTALL_EXPLOITDB=false — skipping exploitdb corpus (~290 MB)" ; \
    fi

# ── Pinned Go tools (fetched + checksum-verified in the go-tools stage) ──
# One COPY per tool: a single-tool version bump only re-pushes its own
# layer. httpx ships as `httpx` upstream; kali's package name — and the
# name operators invoke — is `httpx-toolkit`.
COPY --from=go-tools --chmod=0755 /out/subfinder /usr/local/bin/subfinder
COPY --from=go-tools --chmod=0755 /out/httpx /usr/local/bin/httpx-toolkit
COPY --from=go-tools --chmod=0755 /out/katana /usr/local/bin/katana
COPY --from=go-tools --chmod=0755 /out/nuclei /usr/local/bin/nuclei
COPY --from=go-tools --chmod=0755 /out/naabu /usr/local/bin/naabu
COPY --from=go-tools --chmod=0755 /out/gobuster /usr/local/bin/gobuster
# wpprobe's CVE/plugin-signature database isn't baked in — it writes to
# $XDG_CONFIG_HOME at runtime, and this image has no fixed runtime UID to
# own that path at build time. Run `wpprobe update-db` once per engagement
# (no API key needed; see the GitHub README) before `wpprobe scan`.
COPY --from=wpprobe-build --chmod=0755 /out/wpprobe /usr/local/bin/wpprobe

# Obscura browser provider (empty when INSTALL_OBSCURA=false).
COPY --from=obscura-build /out/ /usr/local/bin/

COPY --from=sandbox-scanner-build --chmod=0755 /out/decepticon-sandbox-scanner /usr/local/bin/decepticon-sandbox-scanner
RUN test -x /usr/local/bin/decepticon-sandbox-scanner \
    && /usr/local/bin/decepticon-sandbox-scanner --help >/dev/null

# ── Tools NOT yet wired into apt-install ──
# Deliberately deferred to follow-up PRs because they need either a
# GitHub-release pull (no apt package) or a pip install:
#   chisel       (GitHub release: jpillora/chisel)
#   ligolo-ng    (GitHub release: nicocha30/ligolo-ng)
#   afl++ / aflplusplus / honggfuzz (apt names + dep weight uncertain)
#   plaso        (pip: ``plaso``; pulls in pyparsing + heavy deps)
#   volatility3  (pip: ``volatility3``; same as operator's host install)
# Operators who need these today can ``pip install volatility3 plaso``
# inside the sandbox via the agent's bash tool. A follow-up PR will add
# them to the image once the right install paths are verified.
#
# Deliberately SKIPPED, not deferred — different tool, not just a missing
# install step:
#   Greenbone/OpenVAS — a full scanner suite needing its own manager +
#     Postgres service, not a CLI binary to drop into this image. If
#     wanted, it belongs in its own containers/greenbone.Dockerfile with a
#     client tool module, the same way C2 gets containers/c2-sliver.Dockerfile
#     / containers/c2-havoc.Dockerfile instead of a sandbox apt package.
#   Veil — unmaintained upstream (no Kali apt package, archived patterns),
#     and its payload-obfuscation use case is already covered by the
#     Havoc/Sliver C2 already baked into this image.
# Atomic Red Team is NOT a binary either (it's a YAML technique-test
# corpus) — it's catalogued as reference data instead, see
# decepticon/tools/references/killchain.yaml.

# Configure tmux: 20K line scrollback buffer. The Python-side output
# truncation (MAX_OUTPUT_CHARS = 30_000 chars) means the agent reads at
# most ~500 lines, but the tmux PS1-marker detection
# (TmuxSessionManager._wait_for_completion) counts ALL markers in the
# scrollback via capture-pane. Commands that produce >N lines cause old
# markers to scroll off, which breaks the count check. 20K handles
# realistic red-team tool output (nmap /24 ≈ 5–25K lines) while cutting
# per-session RSS by ~60% vs the previous 50K.
RUN echo "set-option -g history-limit 20000" > /root/.tmux.conf

# Optional HTTP sandbox daemon — see decepticon_sandbox/server/.
#
# The daemon is OFF by default. The existing dev / local-docker / GCE
# Spot deployments use this image as before (host docker daemon
# `docker exec`s into the container; entrypoint just tails forever).
# When `SANDBOX_DAEMON=1` is set at runtime — Cloud Run multi-container
# deploys do this — the entrypoint replaces the tail loop with the
# FastAPI server, and the agent container talks to it over HTTP
# instead of `docker exec`.
#
# Only `fastapi` + `uvicorn` + `deepagents` are pulled in here; the
# heavier decepticon agent / LLM / langgraph SDKs are deliberately
# left out so the sandbox image doesn't bloat for the >95% of users
# who never enable the daemon.
# Preserve apt-owned packages without RECORD metadata, as in the web-engine layer below.
RUN pip3 install --break-system-packages --no-cache-dir --ignore-installed \
    "fastapi>=0.115.0" \
    "uvicorn>=0.30.0" \
    "deepagents>=0.5.0"

# ── Open-web acquisition engine (insane-search port, ADR-0010) ───────
# decepticon_sandbox/web runs here, inside the dedicated OpenShell web
# sandbox when called by the agent tools. Its public-address policy enforces
# network egress. Python deps:
#   * curl_cffi==0.15.0 — verified TLS-impersonation fetch tier with
#                    CurlOpt.RESOLVE and CurlOpt.PROXY for the public-web guard.
#                    Redirects are checked by our transport, not by curl.
#   * beautifulsoup4 — success-selector proof + DDG result parsing
#   * publicsuffixlist — reject cookies scoped to public suffixes
#   * pyyaml       — WAF profile loading
#   * yt-dlp       — standalone Phase 0 media route (disabled in public web)
# --ignore-installed: the Kali rolling base began shipping apt-managed Python
# packages (certifi, no RECORD file) — plain pip upgrade dies with
# uninstall-no-record-file. Image builds install everything fresh anyway, so
# ignoring the distro-installed copies is safe and keeps the layer
# base-image-drift-proof (the v2.1.0 release build failed on this).
RUN pip3 install --break-system-packages --no-cache-dir --ignore-installed \
    "curl_cffi==0.15.0" \
    "beautifulsoup4>=4.12.0" \
    "publicsuffixlist==1.1.2.20261204" \
    "pyyaml>=6.0.0" \
    "yt-dlp>=2025.1.1" \
    "typing-extensions>=4.0.0" \
    "playwright>=1.48.0"

# Playwright browser tier — the engine's last escalation rung for JS/WAF
# challenges (Cloudflare Turnstile, Akamai, DataDome) that the curl_cffi grid
# can't clear. The node templates in `decepticon_sandbox/web/templates/` launch
# Chromium with the puppeteer-extra stealth stack; their npm deps are installed
# LOCALLY in that dir AFTER the package is COPYed in (see below) — a global
# install does not resolve the stealth plugin's nested evasion deps. node/npm
# are already installed above.
#
# Browser binary: use Kali's system Chromium. `playwright install --with-deps`
# is NOT used — its hardcoded Debian font/xvfb apt list (fonts-liberation,
# xvfb, …) does not exist in the Kali repos and fails the build. apt installs
# Chromium WITH its runtime libs resolved by the distro; the templates launch it
# via executablePath (INSANE_CHROMIUM_PATH). Headless by default (no X server);
# INSANE_HEADLESS=0 + xvfb is the headful path for headless-detecting WAFs.
#
# Gated by a build ARG so lean builds (CI / release-verify) stay ~1 GB
# lighter; enable explicitly with:
#   docker build --build-arg INSTALL_BROWSER=true ...
# Default is `true` so release images keep the WAF-escalation tier. When
# disabled, the ENV below still points at the (absent) binary on purpose —
# a stray browser-tier invocation then fails immediately with a
# missing-executable error instead of falling back to Playwright's Chrome
# download inside the sandbox.
ARG INSTALL_BROWSER=true
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked,id=sandbox-apt-cache \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked,id=sandbox-apt-lists \
    if [ "$INSTALL_BROWSER" = "true" ]; then \
        apt-get update && \
        apt-get install -y --no-install-recommends chromium ; \
    else \
        echo "INSTALL_BROWSER=false — skipping Chromium (~1 GB)" ; \
    fi
ENV INSANE_CHROMIUM_PATH=/usr/bin/chromium

# ── Reverse Engineering: Ghidra 12.1 + radare2 + binwalk (opt-in) ──
#
# Gated by a build ARG so the default sandbox image stays lean
# (~500 MB lighter without JDK 21 + Ghidra). Enable with:
#   docker build --build-arg INSTALL_REVERSING=true ...
#
# Pinned to the 20260513 build of Ghidra 12.1 so the image is
# reproducible. To upgrade: bump the URL + verify the SHA-256 against
# the GitHub release page, then bump GHIDRA_SHA256 below.
ARG INSTALL_REVERSING=false
ARG GHIDRA_VERSION=12.1
ARG GHIDRA_BUILD_DATE=20260513
ARG GHIDRA_SHA256=""
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked,id=sandbox-apt-cache \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked,id=sandbox-apt-lists \
    if [ "$INSTALL_REVERSING" = "true" ]; then \
        apt-get update && \
        apt-get install -y --no-install-recommends --no-install-suggests \
            openjdk-21-jdk-headless \
            radare2 \
            binwalk \
            unzip && \
        curl -fsSL -o /tmp/ghidra.zip \
            "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_BUILD_DATE}.zip" && \
        if [ -n "$GHIDRA_SHA256" ]; then \
            echo "$GHIDRA_SHA256  /tmp/ghidra.zip" | sha256sum -c - ; \
        fi && \
        unzip -q /tmp/ghidra.zip -d /opt && \
        mv "/opt/ghidra_${GHIDRA_VERSION}_PUBLIC" /opt/ghidra && \
        rm /tmp/ghidra.zip ; \
    else \
        echo "INSTALL_REVERSING=false — skipping JDK 21 + Ghidra + radare2 + binwalk" ; \
    fi

ENV GHIDRA_INSTALL_DIR=/opt/ghidra \
    GHIDRA_MCP_URL=http://127.0.0.1:8089 \
    JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64

# Sandbox runtime: decepticon_sandbox (kernel / server / web / browser).
# Agent-side code (backends, agents, middleware, tools) stays in the langgraph
# image. The runtime never imports the management-side ``decepticon`` package.
#
# It is installed root-owned under /usr/local/lib/decepticon-sandbox — inside the
# read-only /usr baseline of an admitted OpenShell runtime — and registered on
# sys.path with a .pth file. ``python3 -I -m decepticon_sandbox.<module>`` then
# resolves in every session (managed OpenShell sessions inherit no PYTHONPATH)
# while workspace files cannot shadow it.
COPY packages/decepticon/decepticon_sandbox /usr/local/lib/decepticon-sandbox/decepticon_sandbox
RUN python3 -c "import pathlib, sysconfig; pathlib.Path(sysconfig.get_paths()['purelib'], 'decepticon-sandbox.pth').write_text('/usr/local/lib/decepticon-sandbox\n')" \
    && python3 -I -c "import decepticon_sandbox.server, decepticon_sandbox.web, decepticon_sandbox.browser"

# Install the Playwright templates' node deps LOCALLY (in their own dir) so the
# stealth plugin's full nested evasion tree (incl. user-preferences) resolves —
# a global install + NODE_PATH does not. The executor shells `node` here, so node
# resolves require() from templates/node_modules.
RUN cd /usr/local/lib/decepticon-sandbox/decepticon_sandbox/web/templates \
    && npm install --no-fund --no-audit --omit=optional \
    && npm cache clean --force

RUN mkdir -p /workspace \
    && chmod 1777 /workspace

# Working directory for the agent's virtual filesystem. The legacy Compose
# service uses the image's root default; the Rust OpenShell policy selects
# UID:GID 1000:1000 for its workload.
WORKDIR /workspace

# Skills are NO LONGER baked into the sandbox image. They live in the
# langgraph container (see ``containers/langgraph.Dockerfile``), where
# they are read in-process by ``FilesystemBackend`` via the
# ``CompositeBackend`` route declared in
# ``decepticon/backends/__init__.py:make_agent_backend``. Skills are
# read-only knowledge — they don't need the sandbox's isolated
# execution environment, and avoiding the HTTP round-trip per skill
# read saves agent-init latency.

COPY containers/sandbox-entrypoint.sh /entrypoint.sh
# Strip any CR so the image builds correctly even from a Windows host
# whose checkout introduced CRLF line endings.
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]

# Healthcheck: verify the sandbox is alive and tmux is usable.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD tmux -V >/dev/null 2>&1 || exit 1

# Keep the container alive so the backend can 'docker exec' into it
CMD ["tail", "-f", "/dev/null"]
