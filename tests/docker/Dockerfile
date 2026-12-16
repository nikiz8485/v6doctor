FROM python:3.12-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 >/dev/null && rm -rf /var/lib/apt/lists/*
COPY src /app/src
ENV PYTHONPATH=/app/src
WORKDIR /app
