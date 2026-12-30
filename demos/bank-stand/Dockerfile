# Bank stand image — serves both the Marshall X decision layer (gateway_boot:app)
# and the synthetic bank backend (bank_backend:app), selected by the compose command.
# Build context must be the repository root.
FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml ./
COPY marshall-x ./marshall-x
COPY policies ./policies
RUN pip install --no-cache-dir . && pip install --no-cache-dir "uvicorn[standard]" httpx

COPY demos/bank-stand/bank_collector.py demos/bank-stand/gateway_boot.py \
     demos/bank-stand/bank_backend.py demos/bank-stand/agents.py ./

ENV PYTHONPATH=/app MARSHALL_X_POLICIES_DIR=/app/policies
EXPOSE 8300 8350
