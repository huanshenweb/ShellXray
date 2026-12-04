FROM alpine:3.20

RUN apk add --no-cache \
    iptables \
    iptables-legacy \
    ip6tables \
    ipset \
    iproute2 \
    dnsmasq \
    ca-certificates \
    curl \
    xz \
    tzdata \
    && ln -sf /sbin/iptables-legacy /sbin/iptables \
    && ln -sf /sbin/iptables-legacy-save /sbin/iptables-save \
    && ln -sf /sbin/iptables-legacy-restore /sbin/iptables-restore \
    && ln -sf /sbin/ip6tables-legacy /sbin/ip6tables \
    && ln -sf /sbin/ip6tables-legacy-save /sbin/ip6tables-save \
    && ln -sf /sbin/ip6tables-legacy-restore /sbin/ip6tables-restore \
    && ln -sf /sbin/iptables-legacy /usr/sbin/iptables \
    && ln -sf /sbin/iptables-legacy-save /usr/sbin/iptables-save \
    && ln -sf /sbin/iptables-legacy-restore /usr/sbin/iptables-restore \
    && ln -sf /sbin/ip6tables-legacy /usr/sbin/ip6tables \
    && ln -sf /sbin/ip6tables-legacy-save /usr/sbin/ip6tables-save \
    && ln -sf /sbin/ip6tables-legacy-restore /usr/sbin/ip6tables-restore

COPY docker/cache/xray-amd64 /opt/xray-seed
COPY dist/shellxray-linux-amd64 /opt/shellxray-seed/shellxray
COPY scripts /opt/shellxray-scripts
COPY docker/router/entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh /opt/shellxray-scripts/*.sh \
    && chmod +x /entrypoint.sh /opt/xray-seed/xray /opt/shellxray-seed/shellxray /opt/shellxray-scripts/*.sh

EXPOSE 8090 10808

ENTRYPOINT ["/entrypoint.sh"]
