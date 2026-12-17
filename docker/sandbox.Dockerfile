# Hardened ReleaseShield Sprint 3 Verification Sandbox
# Base image MUST be pinned by immutable SHA-256 digest at build time:
#   docker build --build-arg NODE_BASE_DIGEST=sha256:<verified-digest> ...
ARG NODE_BASE_DIGEST
FROM node:20-bookworm-slim@${NODE_BASE_DIGEST}

ARG TRIVY_VERSION=0.76.1
ARG TRIVY_SHA256
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256
ARG SEMGREP_VERSION=1.182.1
ARG SEMGREP_RULES_COMMIT

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

# Fail closed if mandatory reproducibility pins are omitted
RUN test -n "${TRIVY_SHA256}" && \
    test -n "${GITLEAKS_SHA256}" && \
    test -n "${SEMGREP_RULES_COMMIT}"

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      git \
      python3 \
      python3-venv \
    && rm -rf /var/lib/apt/lists/*

# Controlled Python venv for Semgrep (never --break-system-packages)
RUN python3 -m venv /opt/semgrep-venv && \
    /opt/semgrep-venv/bin/pip install --no-cache-dir --upgrade pip && \
    /opt/semgrep-venv/bin/pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}" && \
    ln -s /opt/semgrep-venv/bin/semgrep /usr/local/bin/semgrep

# Install Trivy with SHA-256 checksum verification
RUN ARCH="$(dpkg --print-architecture)" && \
    case "${ARCH}" in \
      amd64) TRIVY_ARCH="Linux-64bit" ;; \
      arm64) TRIVY_ARCH="Linux-ARM64" ;; \
      *) echo "Unsupported arch: ${ARCH}" && exit 1 ;; \
    esac && \
    curl -fsSL -o /tmp/trivy.tar.gz \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${TRIVY_ARCH}.tar.gz" && \
    echo "${TRIVY_SHA256}  /tmp/trivy.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy && \
    chmod 0755 /usr/local/bin/trivy && \
    rm -f /tmp/trivy.tar.gz

# Install Gitleaks with SHA-256 checksum verification
RUN ARCH="$(dpkg --print-architecture)" && \
    case "${ARCH}" in \
      amd64) GL_ARCH="linux_x64" ;; \
      arm64) GL_ARCH="linux_arm64" ;; \
      *) echo "Unsupported arch: ${ARCH}" && exit 1 ;; \
    esac && \
    curl -fsSL -o /tmp/gitleaks.tar.gz \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_${GL_ARCH}.tar.gz" && \
    echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks && \
    chmod 0755 /usr/local/bin/gitleaks && \
    rm -f /tmp/gitleaks.tar.gz

# Pre-bake pinned Semgrep rules commit and offline Trivy vulnerability DB
RUN mkdir -p /opt/releaseshield/semgrep-rules /opt/releaseshield/trivy-cache && \
    git init /opt/releaseshield/semgrep-rules && \
    git -C /opt/releaseshield/semgrep-rules remote add origin https://github.com/semgrep/semgrep-rules.git && \
    git -C /opt/releaseshield/semgrep-rules fetch --depth 1 origin "${SEMGREP_RULES_COMMIT}" && \
    git -C /opt/releaseshield/semgrep-rules checkout --detach FETCH_HEAD && \
    TRIVY_CACHE_DIR=/opt/releaseshield/trivy-cache trivy image --download-db-only && \
    test -f /opt/releaseshield/trivy-cache/db/metadata.json

# Generate dependency inventory / SBOM metadata
RUN printf '{\n  "node": "%s",\n  "git": "%s",\n  "trivy": "%s",\n  "gitleaks": "%s",\n  "semgrep": "%s",\n  "semgrepRulesCommit": "%s"\n}\n' \
      "$(node -v)" \
      "$(git --version)" \
      "${TRIVY_VERSION}" \
      "${GITLEAKS_VERSION}" \
      "$(semgrep --version)" \
      "${SEMGREP_RULES_COMMIT}" \
      > /opt/releaseshield/sbom-inventory.json && \
    /opt/semgrep-venv/bin/pip list --format=json > /opt/releaseshield/python-sbom.json

# Create non-root sandbox user
RUN groupadd --gid 10001 sandbox && \
    useradd --uid 10001 --gid 10001 --create-home --shell /bin/bash sandbox && \
    chown -R sandbox:sandbox /opt/releaseshield && \
    mkdir -p /workspace && chown sandbox:sandbox /workspace

ENV HOME=/tmp/sandbox-home \
    TRIVY_CACHE_DIR=/opt/releaseshield/trivy-cache \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0

USER 10001:10001
WORKDIR /workspace
