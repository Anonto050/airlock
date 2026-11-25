# tools (packaging by WP-C; code is WP-B's): mock tools with ground-truth effects and the hash-chained effect log.
# Pin the base image by digest at D1. The server module name is fixed by WP-B (B6).
FROM python:3.12-slim-bookworm
RUN useradd --uid 10004 --no-create-home tools
WORKDIR /app
COPY requirements /app/requirements
RUN pip install --no-cache-dir -r requirements/core.txt -r requirements/http.txt
COPY py /app/py
COPY services /app/services
USER tools
ENV PYTHONPATH=/app/py:/app
CMD ["python", "-m", "services.tools"]
