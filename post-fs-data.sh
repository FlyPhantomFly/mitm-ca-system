#!/system/bin/sh
# post-fs-data.sh - merge custom CA certs over both system trust stores.
# Runs pre-zygote, so every app process inherits the merged view.
# Additive only: stock certs are copied through untouched; a staged file
# whose name collides with a *different* stock cert is skipped.
MODDIR=${0%/*}
LOG="$MODDIR/mitm-ca-system.log"
APEX_CACERTS=/apex/com.android.conscrypt/cacerts
SYS_CACERTS=/system/etc/security/cacerts
WORK=/data/local/tmp/mitm-ca-system

log() {
    echo "$(date '+%m-%d %H:%M:%S') mitm-ca-system: $*" >> "$LOG"
}

# APEX may not be activated yet this early; wait briefly (blocking stage!).
i=0
while [ ! -d "$APEX_CACERTS" ] && [ "$i" -lt 8 ]; do
    sleep 1
    i=$((i + 1))
done

# Count staged custom certs first; stay a complete no-op if there are none.
n_custom=0
for f in "$MODDIR"/certs/*.0; do
    [ -f "$f" ] && n_custom=$((n_custom + 1))
done
if [ "$n_custom" -eq 0 ]; then
    log "no custom certs staged, nothing to do"
    exit 0
fi

# Rebuild a clean merged store every boot: stock + custom, nothing else.
rm -rf "$WORK"
mkdir -p "$WORK" || { log "FATAL: cannot create $WORK"; exit 0; }
n_stock=0
if [ -d "$APEX_CACERTS" ]; then
    for c in "$APEX_CACERTS"/*; do
        [ -f "$c" ] || continue
        cp "$c" "$WORK/" 2>/dev/null && n_stock=$((n_stock + 1))
    done
fi
n_add=0
n_skip=0
for f in "$MODDIR"/certs/*.0; do
    [ -f "$f" ] || continue
    base=$(basename "$f")
    if [ -e "$WORK/$base" ]; then
        if cmp -s "$f" "$WORK/$base"; then
            continue
        fi
        log "WARN: $base collides with a stock cert, keeping stock"
        n_skip=$((n_skip + 1))
        continue
    fi
    cp "$f" "$WORK/$base" && n_add=$((n_add + 1))
done
chmod 644 "$WORK"/*.0 2>/dev/null
# Platform TrustManager silently skips files without the system_file
# context, so label everything we staged (best-effort).
chcon -R u:object_r:system_file:s0 "$WORK" 2>/dev/null || true

if mount --bind "$WORK" "$APEX_CACERTS" 2>/dev/null; then
    log "apex store bound ($n_stock stock + $n_add added, $n_skip skipped)"
else
    log "apex bind FAILED (apex not ready? service.sh will retry)"
fi
if mount --bind "$WORK" "$SYS_CACERTS" 2>/dev/null; then
    log "system store bound"
else
    log "system bind FAILED"
fi
exit 0
