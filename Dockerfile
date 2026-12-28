# syntax=docker/dockerfile:1
# Backend image: FastAPI (api.py), detector (watcher_entry.py), DB bootstrap (docker_init.py),
# CloudWatch puller (cloudwatch_watcher.py)
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HF_HOME=/opt/hf-cache \
    HF_HUB_DOWNLOAD_TIMEOUT=60 \
    LOCAL_LOG_FILE=/data/app.log

WORKDIR /app

# 1) CPU-only torch FIRST (~200 MB instead of ~554 MB torch + ~3 GB of nvidia-* libs)
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install torch --index-url https://download.pytorch.org/whl/cpu

# 2) LOCK that exact torch build with a constraints file. Without this, pip may decide the
#    installed CPU torch doesn't satisfy a requirement and re-download the CUDA torch from PyPI
#    (that is what made the previous build take an hour).
RUN pip freeze | grep -i '^torch==' > /tmp/constraints.txt && cat /tmp/constraints.txt

# 3) Everything else, with torch frozen. requirements.docker.txt must NOT list torch.
COPY requirements.docker.txt .
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install -c /tmp/constraints.txt -r requirements.docker.txt

# Fail the build early if a CUDA/nvidia package sneaked in anyway
RUN ! pip list 2>/dev/null | grep -i '^nvidia' || (echo "ERROR: nvidia/CUDA packages were installed"; exit 1)

# Bake the embedding model into the image
RUN python -c "from sentence_transformers import SentenceTransformer as S; S('sentence-transformers/all-MiniLM-L6-v2')"

COPY *.py ./

RUN useradd --create-home --uid 1000 app \
 && mkdir -p /data && chown app:app /data
USER app

EXPOSE 8000
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]