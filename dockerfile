
# Minimal, pinned Python base image
FROM python:3.11.9-slim-bookworm

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Prevent Python from creating unnecessary files
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Create a dedicated non-root user
RUN groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 \
       --gid appuser --no-create-home appuser

# Set application directory
WORKDIR /app

# Install dependencies separately for better build caching
COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

# Copy application source
COPY --chown=root:root app/ /app/app/

# Create persistent database directory
RUN mkdir -p /data \
    && chown appuser:appuser /data \
    && ln -s /data/vulntracker.db /app/app/vulntracker.db

# Run application as non-root
USER 10001:10001

# FastAPI working directory
WORKDIR /app/app

# Expose application port
EXPOSE 8000

# Container health check
HEALTHCHECK --interval=30s \
    --timeout=5s \
    --start-period=10s \
    --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

# Start FastAPI
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
