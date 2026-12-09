FROM python:3.14-slim
WORKDIR /app
COPY relay-requirements.txt .
RUN pip install --no-cache-dir -r relay-requirements.txt
COPY relay.py .
USER 10001
CMD ["sh", "-c", "exec uvicorn relay:app_factory --factory --host 0.0.0.0 --port ${PORT:-8080} --workers 1 --no-access-log"]
