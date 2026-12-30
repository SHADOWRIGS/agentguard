# Marshall X gateway — production image.
#
# Two stages: the builder installs the package into a virtualenv; the runtime
# image gets only that virtualenv and the policies, runs as an unprivileged
# user, and holds no source tree, tests, demos or business files (.dockerignore).
#
# Live mode (MARSHALL_X_DRY_RUN=false) refuses to start without real secrets:
# see .env.example for what it checks. Mount a volume on /data for the vault.

FROM python:3.12-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md ./
COPY marshall_x ./marshall_x
RUN python -m venv /venv && /venv/bin/pip install .

FROM python:3.12-slim
ENV PATH=/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MARSHALL_X_DRY_RUN=true \
    MARSHALL_X_POLICIES_DIR=/app/policies \
    MARSHALL_X_VAULT_PATH=/data/marshall_x.db
RUN groupadd --system --gid 10001 marshall-x \
 && useradd --system --uid 10001 --gid marshall-x --home-dir /app --shell /usr/sbin/nologin marshall-x \
 && mkdir -p /app /data && chown marshall-x:marshall-x /data
COPY --from=builder /venv /venv
COPY --chown=root:root policies /app/policies
WORKDIR /app
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=2).status == 200 else 1)"
CMD ["python", "-m", "marshall_x"]
