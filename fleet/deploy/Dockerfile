# agentdrift fleet hub. Build from the repository root:
#   docker build -f fleet/deploy/Dockerfile -t agentdrift-hub .
FROM python:3.12-slim

RUN useradd --create-home --uid 10001 hub
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY fleet ./fleet
RUN pip install --no-cache-dir . "./fleet[postgres]"
# the desktop agent people download from this hub (/download/agentdrift-setup.ps1)
RUN pip wheel --no-cache-dir --no-deps -w /app/downloads . && rm -rf build
ENV AGENTDRIFT_HUB_DOWNLOADS=/app/downloads

USER hub
EXPOSE 8780
# AGENTDRIFT_HUB_DB=postgresql://user:password@host:5432/agentdrift
# TLS is terminated by the platform ingress / reverse proxy in front of this container.
CMD ["agentdrift-fleet", "hub", "serve", "--host", "0.0.0.0", "--port", "8780", "--secure-cookies"]
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8780/healthz', timeout=4)"
