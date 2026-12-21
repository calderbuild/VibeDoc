# VibeDoc v2.0 - Bidirectional AI Architecture Studio
FROM python:3.12-slim

LABEL org.opencontainers.image.title="VibeDoc"
LABEL org.opencontainers.image.description="Bidirectional AI Architecture Studio: Idea -> Agent Spec Pack & Backend Code -> Architecture Map + Gap Audit"
LABEL org.opencontainers.image.version="2.0.0"
LABEL org.opencontainers.image.source="https://github.com/calderbuild/VibeDoc"

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOST=0.0.0.0 \
    PORT=7860 \
    ENVIRONMENT=production

# Minimal runtime utility for container healthcheck
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Run as non-root user
RUN useradd --create-home --uid 1000 appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 7860

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD curl -fsS http://localhost:7860/api/health || exit 1

CMD ["python", "app.py"]
