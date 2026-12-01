FROM python:3.13-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends tcpdump \
    && rm -rf /var/lib/apt/lists/*
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" PYTHONUNBUFFERED=1
WORKDIR /lab
COPY testbed/requirements.txt testbed/
RUN python -m pip install --no-cache-dir -r testbed/requirements.txt
COPY examples/assets.csv examples/
COPY testbed/*.py testbed/
