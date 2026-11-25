# llm-proxy (WP-C, C12). Stdlib only. Pin the base image by digest at D1 (G-DOCKER).
FROM python:3.12-slim-bookworm
RUN useradd --uid 10001 --no-create-home proxy
WORKDIR /app
COPY services/llm-proxy/llmproxy /app/llmproxy
USER proxy
ENV PYTHONPATH=/app PROXY_HOST=0.0.0.0 PROXY_PORT=8089 BACKEND=replay
EXPOSE 8089
CMD ["python", "-m", "llmproxy"]
