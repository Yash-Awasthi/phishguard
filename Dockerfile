FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    OMP_NUM_THREADS=1 \
    OPENBLAS_NUM_THREADS=1 \
    MKL_NUM_THREADS=1 \
    NUMEXPR_NUM_THREADS=1

WORKDIR /app

RUN groupadd --system phishguard \
    && useradd --system --gid phishguard --create-home --home-dir /home/phishguard phishguard

# Install pinned runtime dependencies first so code changes do not rebuild them.
COPY requirements.lock ./
RUN pip install --no-cache-dir -r requirements.lock

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .

COPY models ./models
COPY extension ./extension
COPY data/sample ./data/sample
COPY data/dataset ./data/dataset

RUN mkdir -p /app/state /app/models/candidates && chown -R phishguard:phishguard /app

USER phishguard

ENV PHISHGUARD_DB_PATH=/app/state/phishguard.db \
    PHISHGUARD_MODEL_DIR=/app/models \
    PHISHGUARD_EXTENSION_DIR=/app/extension \
    PHISHGUARD_SAMPLE_DIR=/app/data/sample \
    PHISHGUARD_DATASET_SNAPSHOT=/app/data/dataset/phishguard_urls.csv.gz

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=25s --retries=5 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"]

CMD ["uvicorn", "phishguard.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
