FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml .
COPY agentguard ./agentguard
RUN pip install --no-cache-dir .

COPY policies ./policies

# Tools must never run with more rights than they need.
RUN useradd --system --uid 10001 marshalix && mkdir /data && chown marshalix /data
USER marshalix

EXPOSE 8000 8100

ENV AGENTGUARD_DRY_RUN=true
ENV AGENTGUARD_POLICIES_DIR=/app/policies

# The gateway. The Governor service runs from the same image with
# `python -m agentguard.governor_service`.
CMD ["python", "-m", "agentguard"]
