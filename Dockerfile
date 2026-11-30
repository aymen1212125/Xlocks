FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY xlocks ./xlocks
RUN pip install --no-cache-dir ".[proxy]" \
 && useradd --uid 10001 --create-home xlocks \
 && mkdir /data && chown xlocks:xlocks /data
USER xlocks
# Inside the container services listen on all interfaces; docker-compose.yml limits exposure.
ENV XLOCKS_HOME=/data XLOCKS_DNS_HOST=0.0.0.0 XLOCKS_WEB_HOST=0.0.0.0 XLOCKS_PROXY_HOST=0.0.0.0
EXPOSE 5300/udp 5300/tcp 8080 8787
CMD ["xlocks", "start"]
