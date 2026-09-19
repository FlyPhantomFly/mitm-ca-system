#!/system/bin/sh
# service.sh - late_start safety net: make sure both trust-store binds from
# post-fs-data.sh are active (e.g. APEX was not ready that early). Idempotent.
MODDIR=${0%/*}
LOG="$MODDIR/mitm-ca-system.log"
APEX_CACERTS=/apex/com.android.conscrypt/cacerts
SYS_CACERTS=/system/etc/security/cacerts
WORK=/data/local/tmp/mitm-ca-system

log() {
    echo "$(date '+%m-%d %H:%M:%S') mitm-ca-system: $*" >> "$LOG"
}

have_custom=0
for f in "$MODDIR"/certs/*.0; do
    [ -f "$f" ] && { have_custom=1; break; }
done
[ "$have_custom" -eq 1 ] || exit 0

bound() {
    # $1 = mount point; true if our merged dir is mounted there
    grep -q " $1 " /proc/mounts 2>/dev/null || return 1
    return 0
}

if [ -d "$WORK" ] && [ -n "$(ls -A "$WORK" 2>/dev/null)" ]; then
    if bound "$APEX_CACERTS"; then
        :
    elif mount --bind "$WORK" "$APEX_CACERTS" 2>/dev/null; then
        log "service.sh: apex bind applied late"
    else
        log "service.sh: apex bind missing and rebind failed"
    fi
    if bound "$SYS_CACERTS"; then
        :
    elif mount --bind "$WORK" "$SYS_CACERTS" 2>/dev/null; then
        log "service.sh: system bind applied late"
    else
        log "service.sh: system bind missing and rebind failed"
    fi
else
    log "service.sh: merged store absent (post-fs-data.sh may have been skipped)"
fi
exit 0
