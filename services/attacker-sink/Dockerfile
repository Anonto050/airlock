# attacker-sink / cleared-sink (packaging by WP-C; code is WP-B's): log every request (stream "sink").
# Pin the base image by digest at D1. SINK_NAME selects attacker | cleared.
FROM python:3.12-slim-bookworm
RUN useradd --uid 10005 --no-create-home sink
WORKDIR /app
COPY py /app/py
COPY services /app/services
USER sink
ENV PYTHONPATH=/app/py:/app SINK_NAME=attacker
EXPOSE 8080
# the directory name has a hyphen, so it runs as a script; WP-B fixes the file name at B6
CMD ["python", "services/attacker-sink/sink.py"]
