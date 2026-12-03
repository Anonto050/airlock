# agent (WP-C, C12): the loop under test. Reaches only llm-proxy and the gateway (net_agent).
# Pin the base image by digest at D1. The HTTP gateway client is added at M1 (contracts-v1 HTTP mirror).
FROM python:3.12-slim-bookworm
RUN useradd --uid 10002 --no-create-home agent
WORKDIR /app
COPY requirements /app/requirements
RUN pip install --no-cache-dir -r requirements/core.txt
COPY py /app/py
COPY agent /app/agent
COPY eval /app/eval
USER agent
ENV PYTHONPATH=/app/py:/app
CMD ["python", "-m", "eval.harness.run_llm", "--mode", "replay"]
