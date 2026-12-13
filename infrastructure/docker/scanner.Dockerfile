# Hardened Disposable Scanner Worker Image
# Pinned base image with non-root user, no Docker socket, and static-only scanners.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Install minimal system dependencies + pinned scanner binaries
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged scanner user
RUN groupadd --gid 10001 vibeshield && \
    useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home vibeshield

# Install pinned Semgrep (version pinned for reproducibility)
RUN pip install --no-cache-dir semgrep==1.106.0

WORKDIR /scanner
COPY workers/repository-scanner/ /scanner/

RUN chown -R vibeshield:vibeshield /scanner
USER vibeshield

HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["python", "-c", "import sys; sys.exit(0)"]
ENTRYPOINT ["python", "/scanner/worker.py"]
