FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Create non-root user for security
RUN useradd --create-home --shell /bin/bash fathibot

COPY pyproject.toml requirements.txt README.md ./
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY src ./src
RUN pip install --no-deps . && \
    mkdir -p /app/data/reference_photos /app/logs/scammer_photos && \
    chown -R fathibot:fathibot /app

USER fathibot

VOLUME ["/app/data", "/app/logs"]

CMD ["fathibot"]
