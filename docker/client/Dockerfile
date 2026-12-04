FROM alpine:3.20

RUN apk add --no-cache \
    curl \
    bind-tools \
    iproute2 \
    iputils \
    netcat-openbsd \
    ca-certificates

COPY docker/client/entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
