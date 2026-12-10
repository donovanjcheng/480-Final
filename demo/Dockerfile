FROM python:3.13-slim-trixie
ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN apt-get update && apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src/ src/
RUN python -m pip install --no-cache-dir .
COPY demo/ demo/
COPY evaluation/held-out.tar.gz evaluation/
RUN mkdir /data /incoming && chown 65534:65534 /data
USER 65534:65534
ENV DEMO_DATA=/data DEMO_INCOMING=/incoming
EXPOSE 8765
CMD ["python", "-m", "demo", "serve", "--host", "0.0.0.0", "--port", "8765"]
