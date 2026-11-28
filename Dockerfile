# syntax=docker/dockerfile:1
# Backend image: FastAPI (api.py), detector (watcher_entry.py), DB bootstrap (docker_init.py)
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HF_HOME=/opt/hf-cache \
    LOCAL_LOG_FILE=/data/app.log

WORKDIR /app

# CPU-only torch FIRST. The default PyPI wheel pulls ~3 GB of CUDA libraries
# that are useless for all-MiniLM-L6-v2 on a laptop.
RUN pip install torch --index-url https://download.pytorch.org/whl/cpu

COPY requirements.docker.txt .
RUN pip install -r requirements.docker.txt

# Bake the embedding model into the image so the first incident is not slow
# and the container works without internet access to HuggingFace.
RUN python -c "from sentence_transformers import SentenceTransformer as S; S('sentence-transformers/all-MiniLM-L6-v2')"

COPY *.py ./

# non-root user; /data is the shared log volume (app.log)
RUN useradd --create-home --uid 1000 app \
 && mkdir -p /data && chown app:app /data
USER app

EXPOSE 8000
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]