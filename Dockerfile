# syntax=docker/dockerfile:1.7

# ==============================================================================
# Builder stage: compile wheels and build the virtual environment
# ==============================================================================
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    pkg-config \
    libxml2-dev \
    libxslt1-dev \
    libxmlsec1-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

COPY pyproject.toml constraints.txt README.md LICENSE ./
COPY src ./src

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip setuptools \
    && /opt/venv/bin/pip install --no-cache-dir -c constraints.txt ".[k8s-jobs,postgres]" \
    && rm -f /opt/venv/lib/python3.12/site-packages/pip/_vendor/bom.cdx.json \
             /opt/venv/lib/python3.12/site-packages/pip/_vendor/vendor.txt

# ==============================================================================
# Runtime stage: same Python base as the builder so /opt/venv's interpreter
# and compiled extensions resolve. A different base (e.g. distroless) leaves
# the venv shebang pointing at a missing interpreter.
# ==============================================================================
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS runtime

ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_TEMPLATES_VERSION=10.5.2
ARG NIKTO_VERSION=2.5.0
ARG TARGETARCH=amd64

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    nmap \
    sqlmap \
    perl \
    libwww-perl \
    libnet-ssleay-perl \
    libjson-perl \
    libxml2 \
    libxslt1.1 \
    libxmlsec1 \
    libxmlsec1-openssl \
    libzstd1 \
    libpango-1.0-0 \
    libpangoft2-1.0-0 \
    libcairo2 \
    libgdk-pixbuf-2.0-0 \
    zlib1g \
    shared-mime-info \
    fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# Install nikto
RUN curl -fsSL -o /tmp/nikto.tar.gz \
      "https://github.com/sullo/nikto/archive/refs/tags/${NIKTO_VERSION}.tar.gz" \
    && mkdir -p /opt/nikto \
    && tar -xzf /tmp/nikto.tar.gz -C /opt/nikto --strip-components=1 \
    && ln -sf /opt/nikto/program/nikto.pl /usr/local/bin/nikto \
    && rm -f /tmp/nikto.tar.gz

# Install nuclei
RUN curl -fsSL -o /tmp/nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip" \
    && python -c "from zipfile import ZipFile; ZipFile('/tmp/nuclei.zip').extract('nuclei', '/usr/local/bin')" \
    && chmod +x /usr/local/bin/nuclei \
    && rm -f /tmp/nuclei.zip

# Install nuclei templates
RUN curl -fsSL -o /tmp/nuclei-templates.tar.gz \
      "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz" \
    && mkdir -p /var/lib/ishastra/nuclei-templates \
    && tar -xzf /tmp/nuclei-templates.tar.gz -C /var/lib/ishastra/nuclei-templates --strip-components=1 \
    && rm -f /tmp/nuclei-templates.tar.gz

RUN groupadd -r -g 10001 ishastra \
    && useradd -r -u 10001 -g ishastra -d /app -s /usr/sbin/nologin ishastra \
    && mkdir -p /app /var/lib/ishastra /tmp/ishastra \
    && chown -R ishastra:ishastra /app /var/lib/ishastra /tmp/ishastra

COPY --from=builder /opt/venv /opt/venv

# The runtime never installs packages. Drop pip from both interpreters so the
# image does not carry build-time pip CVEs or the vendored SBOM scanners read
# as installed packages.
RUN rm -rf /usr/local/lib/python3.12/ensurepip/_bundled/*.whl \
             /usr/local/lib/python3.12/site-packages/pip \
             /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
             /opt/venv/lib/python3.12/site-packages/pip \
             /opt/venv/lib/python3.12/site-packages/pip-*.dist-info \
    && rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12 \
             /opt/venv/bin/pip /opt/venv/bin/pip3 /opt/venv/bin/pip3.12

ENV PATH="/opt/venv/bin:/usr/local/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    ISHASTRA_DB=/var/lib/ishastra/ishastra.db \
    HOME=/var/lib/ishastra \
    NUCLEI_TEMPLATES_DIR=/var/lib/ishastra/nuclei-templates

WORKDIR /app

USER ishastra

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/opt/venv/bin/python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"]

ENTRYPOINT ["/opt/venv/bin/ishastra"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
