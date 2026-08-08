FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8088 \
    TPOT_LOG_PATH=/var/log/owa-honeypot/owa-honeypot.jsonl

WORKDIR /app

COPY requirements.txt .
RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip install --no-cache-dir -r requirements.txt

COPY owa_pot.py .
COPY static ./static
COPY templates ./templates

RUN useradd --system --uid 10001 --home-dir /app owapot \
    && mkdir -p /var/log/owa-honeypot \
    && chown -R owapot:owapot /app /var/log/owa-honeypot

USER 10001
EXPOSE 8088

CMD ["python", "owa_pot.py"]
