FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EXPOSURE_DB=/data/exposure.db

WORKDIR /app
COPY server.py /app/server.py
RUN mkdir -p /data

EXPOSE 8080
CMD ["python3", "/app/server.py"]
