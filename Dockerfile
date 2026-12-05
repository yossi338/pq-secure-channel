FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir ".[all]"
COPY demo ./demo
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1
