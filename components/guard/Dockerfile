FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY marshalix_guard ./marshalix_guard
COPY policies ./policies
RUN pip install --no-cache-dir . && useradd -r -u 10001 guard && mkdir -p /app/data && chown guard /app/data
USER guard
ENV MARSHALIX_GUARD_POLICY=/app/policies/default.yaml MARSHALIX_GUARD_AUDIT=/app/data/audit.jsonl
EXPOSE 8787
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8787/health')"
CMD ["uvicorn", "--factory", "marshalix_guard.api:create_app", "--host", "0.0.0.0", "--port", "8787"]
