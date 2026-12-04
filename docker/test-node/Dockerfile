FROM alpine:3.20

RUN apk add --no-cache python3 openssl iproute2 ca-certificates

COPY docker/cache/xray-amd64/xray /usr/local/bin/xray
COPY docker/test-node/entrypoint.sh /entrypoint.sh
COPY docker/test-node/target-entrypoint.sh /target-entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh /target-entrypoint.sh \
    && chmod +x /usr/local/bin/xray /entrypoint.sh /target-entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
