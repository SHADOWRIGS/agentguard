FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml .
RUN pip install --no-cache-dir .

COPY . .

EXPOSE 8000

ENV AGENTGUARD_DRY_RUN=true
ENV AGENTGUARD_POLICIES_DIR=/app/policies

CMD ["python", "-m", "agentguard"]
