# Alpine rather than Debian slim: the slim image carries glibc and tar CVEs
# (e.g. CVE-2019-1010022, CVE-2005-2541) that Debian has no fixed package
# for. Python 3.15 rather than 3.12: the 3.12.16 image carries pip 25.0.1
# (bundled certifi with compromised eMudhra certs, CVE-2026-133949) and krb5;
# 3.15.2 ships pip 26.2.2 and no krb5. Pinned to a patch release.
FROM python:3.15.2-alpine3.24

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TENANT_ANALYZER_DATA_DIR=/data

WORKDIR /app

# Pull Alpine's patched OS packages on top of the base image (e.g. zlib
# 1.3.2-r1 -> 1.4-r0, openssl 3.5.9 -> 3.5.10, sqlite, libffi, busybox),
# which the upstream python image hasn't been rebuilt with yet.
RUN apk upgrade --no-cache

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn==23.0.0

COPY . .

# Run unprivileged; the synced SQLite cache lives on the /data volume.
RUN adduser -S -D -H -u 10001 analyzer \
    && mkdir -p /data && chown analyzer /data
USER analyzer
VOLUME ["/data"]

EXPOSE 8888

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8888/static/css/style.css', timeout=4)"]

# Exactly one worker: signed-in sessions and sync progress live in this
# process's memory, so a second worker wouldn't see them. Threads give the
# concurrency instead (page loads while a sync is running).
CMD ["gunicorn", "--bind", "0.0.0.0:8888", "--workers", "1", "--threads", "8", "--timeout", "120", "app:app"]
