FROM python:3.12-slim

WORKDIR /app

COPY . .
RUN pip install --no-cache-dir .

EXPOSE 8000

ENV MARSHALIX_DRY_RUN=true
ENV MARSHALIX_POLICIES_DIR=/app/policies

CMD ["python", "-m", "marshalix"]
