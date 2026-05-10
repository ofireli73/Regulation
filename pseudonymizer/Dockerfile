FROM python:3.12-slim

# non-root user – GDPR: least privilege
RUN groupadd -r pseudo && useradd -r -g pseudo -u 1001 pseudo

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/

# read-only filesystem except explicit volumes
RUN chown -R pseudo:pseudo /app
USER pseudo

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"

CMD ["uvicorn", "src.api:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
