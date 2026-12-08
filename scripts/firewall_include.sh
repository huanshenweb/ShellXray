#!/bin/sh
# ShellXray Non-Blocking UCI Firewall Include for Xiaomi MiWiFi / OpenWrt 18.06-21.02
# IMPORTANT: Must return immediately (exit 0) so fw3 reload / boot never blocks!

DATA_DIR="/data/ShellXray"
TMP_DIR="/tmp/ShellXray"

# Bail out cleanly (no-op) if binary does not exist or manual disable marker is set
[ -x "$DATA_DIR/shellxray" ] || exit 0
[ -e "$DATA_DIR/panel.disabled" ] && exit 0

(
    trap '' HUP INT TERM
    # On initial cold boot, wait asynchronously until br-lan IPv4 is ready
    for _ in 1 2 3 4 5 6; do
        ip -4 addr show br-lan 2>/dev/null | grep -q "inet " && break
        sleep 3
    done

    mkdir -p "$TMP_DIR"

    # Preserve persistent Dropbear SSH host key on Xiaomi ramfs /etc across reboots
    if [ ! -s /etc/dropbear/dropbear_rsa_host_key ] && [ -s /data/etc/dropbear_rsa_host_key ]; then
        mkdir -p /etc/dropbear
        cp -f /data/etc/dropbear_rsa_host_key /etc/dropbear/dropbear_rsa_host_key
        chmod 600 /etc/dropbear/dropbear_rsa_host_key
    fi

    # Keep single-instance 3s Fail-Open watchdog daemon alive (<=6s recovery on xray crash/OOM)
    if [ -x "$DATA_DIR/scripts/watchdog.sh" ]; then
        SHELLXRAY_DATA_DIR="$DATA_DIR" SHELLXRAY_TMP_DIR="$TMP_DIR" "$DATA_DIR/scripts/watchdog.sh" daemon </dev/null >/dev/null 2>&1 &
    fi

    if ! pidof shellxray >/dev/null 2>&1; then
        # Lock ONLY around cold-boot xz extraction + launch (and close FD 9 in child daemon so lock never leaks!)
        (
            if command -v flock >/dev/null 2>&1; then
                exec 9>"$TMP_DIR/boot_extract.lock"
                flock -n 9 || exit 0
            fi

            if [ ! -x "$TMP_DIR/xray" ] && [ -f "$DATA_DIR/xray.xz" ]; then
                xz -dc "$DATA_DIR/xray.xz" > "$TMP_DIR/xray.part" && chmod +x "$TMP_DIR/xray.part" && mv -f "$TMP_DIR/xray.part" "$TMP_DIR/xray"
            fi
            for geo in geoip.dat geosite.dat; do
                if [ ! -f "$TMP_DIR/$geo" ] && [ -f "$DATA_DIR/${geo}.xz" ]; then
                    xz -dc "$DATA_DIR/${geo}.xz" > "$TMP_DIR/${geo}.part" && mv -f "$TMP_DIR/${geo}.part" "$TMP_DIR/$geo"
                fi
            done

            if ! pidof shellxray >/dev/null 2>&1; then
                "$DATA_DIR/shellxray" \
                    --lan-iface br-lan \
                    --data-dir "$DATA_DIR" \
                    --tmp-dir "$TMP_DIR" 9>&- </dev/null >/dev/null 2>&1 &
            fi
        )
    fi
) </dev/null >/dev/null 2>&1 &

exit 0
