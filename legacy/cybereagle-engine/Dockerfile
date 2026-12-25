FROM python:3.12-slim AS base

RUN addgroup --system ag && adduser --system --ingroup ag ag

WORKDIR /app

COPY pyproject.toml .
RUN pip install --no-cache-dir . && rm -rf /root/.cache

COPY . .
RUN chown -R ag:ag /app

USER ag

ENV AGENTGUARD_DRY_RUN=true
ENV AGENTGUARD_POLICIES_DIR=/app/policies

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"

CMD ["uvicorn", "agentguard.gateway.app:app", "--host", "0.0.0.0", "--port", "8000"]
