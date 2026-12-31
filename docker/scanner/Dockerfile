FROM node:22-bookworm-slim

ARG TRIVY_VERSION=0.58.1
ARG GITLEAKS_VERSION=8.21.2

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    ca-certificates \
    python3 \
    python3-pip \
    python3-venv \
  && rm -rf /var/lib/apt/lists/*

# Install Semgrep in an isolated venv
RUN python3 -m venv /opt/semgrep \
  && /opt/semgrep/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 semgrep \
  && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep

# Install Trivy using official install script
RUN curl -sSfL --retry 5 --retry-delay 3 https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
  | sh -s -- -b /usr/local/bin

# Install Gitleaks
RUN curl -sSfL --retry 5 --retry-delay 3 "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
  | tar -xz -C /usr/local/bin gitleaks

WORKDIR /app

COPY package.json package-lock.json tsconfig.json ./
COPY packages/core ./packages/core
COPY packages/cli ./packages/cli

RUN npm ci --include-workspace-root --workspace=@releaseshield/core --workspace=releaseshield \
  && npm run build --workspace=@releaseshield/core \
  && npm run build --workspace=releaseshield

COPY docker/scanner/entrypoint.mjs /app/entrypoint.mjs

ENTRYPOINT ["node", "/app/entrypoint.mjs"]
