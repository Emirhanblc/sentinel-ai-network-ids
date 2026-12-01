FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements-api.txt .
RUN pip install --no-cache-dir -r requirements-api.txt
COPY src src
COPY simulator simulator
COPY models/metrics.json models/metrics.json
COPY docker-entrypoint.py /usr/local/bin/docker-entrypoint.py

RUN useradd --create-home ids
EXPOSE 8000
ENTRYPOINT ["python", "/usr/local/bin/docker-entrypoint.py"]
CMD ["uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
