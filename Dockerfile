# Reusable static-analysis toolbox for Kotlin and mixed-language repositories.
FROM eclipse-temurin:21-jre-jammy

ARG SEMGREP_VERSION=1.189.0
ARG PYYAML_VERSION=6.0.4
ARG DETEKT_VERSION=1.23.8
ARG TRIVY_VERSION=0.77.0
ARG GITLEAKS_VERSION=8.30.1

ENV DEBIAN_FRONTEND=noninteractive \
    PATH="/opt/semgrep/bin:/usr/local/bin:${PATH}" \
    JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=65 -Dfile.encoding=UTF-8"

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash ca-certificates curl git jq python3 python3-venv unzip \
 && rm -rf /var/lib/apt/lists/*

# Semgrep Community Edition.
RUN python3 -m venv /opt/semgrep \
 && /opt/semgrep/bin/pip install --no-cache-dir --upgrade pip \
 && /opt/semgrep/bin/pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"

# Python runtime for profile parsing and report normalization.
RUN python3 -m venv /opt/audit-venv \
 && /opt/audit-venv/bin/pip install --no-cache-dir "PyYAML==${PYYAML_VERSION}"

# Detekt stable 1.x CLI. It is independent of the scanned project's Gradle setup.
RUN curl -fsSL \
      "https://github.com/detekt/detekt/releases/download/v${DETEKT_VERSION}/detekt-cli-${DETEKT_VERSION}.zip" \
      -o /tmp/detekt.zip \
 && mkdir -p /opt/detekt \
 && unzip -q /tmp/detekt.zip -d /opt/detekt \
 && ln -s "/opt/detekt/detekt-cli-${DETEKT_VERSION}/bin/detekt-cli" /usr/local/bin/detekt \
 && rm -f /tmp/detekt.zip

# Trivy official release binary, with checksum verification.
RUN set -eux; \
    cd /tmp; \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" -o "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"; \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt" -o trivy_checksums.txt; \
    grep "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" trivy_checksums.txt | sha256sum --check -; \
    tar -xzf "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" trivy; \
    install -m 0755 /tmp/trivy /usr/local/bin/trivy; \
    rm -f "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" trivy_checksums.txt /tmp/trivy

# Gitleaks official release binary, with checksum verification.
RUN set -eux; \
    cd /tmp; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" -o "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" -o gitleaks_checksums.txt; \
    grep "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" gitleaks_checksums.txt | sha256sum --check -; \
    tar -xzf "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" gitleaks; \
    install -m 0755 /tmp/gitleaks /usr/local/bin/gitleaks; \
    rm -f "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" gitleaks_checksums.txt /tmp/gitleaks

COPY detekt.yml /opt/audit/detekt.yml
COPY audit.py /opt/audit/audit.py
COPY test_audit.py /opt/audit/test_audit.py
COPY audit.sh /usr/local/bin/audit
RUN chmod 0755 /usr/local/bin/audit \
 && /opt/audit-venv/bin/python -m py_compile /opt/audit/audit.py /opt/audit/test_audit.py \
 && (cd /opt/audit && /opt/audit-venv/bin/python -m unittest -v test_audit) \
 && semgrep --version \
 && detekt --version \
 && trivy --version \
 && gitleaks version

WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/audit"]
CMD ["all"]