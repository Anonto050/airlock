# edge-course (packaging by WP-C per plan W.0; the code is WP-B's). Course framework + NCJ middleware + AIRLOCK SEs.
# Pin the base image by digest and the course submodule at a93b66c at D1. The entry point is set by WP-B (B7).
FROM python:3.12-slim-bookworm
RUN useradd --uid 10003 --no-create-home edge
WORKDIR /app
COPY requirements /app/requirements
RUN pip install --no-cache-dir -r requirements/core.txt -r requirements/http.txt
COPY py /app/py
COPY services /app/services
USER edge
ENV PYTHONPATH=/app/py:/app AIRLOCK_IMPL=real AIRLOCK_NCJ=real
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "airlock.http:app", "--host", "0.0.0.0", "--port", "8000"]
