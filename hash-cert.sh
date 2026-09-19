#!/system/bin/sh
# hash-cert.sh [--pem-out FILE] <certfile>
# Prints "<subject_hash_old>.0" for the certificate. With --pem-out, also
# writes the normalized PEM encoding there (handy for trust-store staging).
# Only needs: sh, base64, md5sum, xxd, dd/mktemp (BusyBox set is plenty).
# POSIX-sh clean on purpose, so it also runs under bash for host testing.
#
# Algorithm (matches `openssl x509 -subject_hash_old`):
#   name = hex( MD5(subject_DER)[3] MD5[2] MD5[1] MD5[0] ) + ".0"
# where subject_DER is the exact DER bytes (tag+length+value) of the
# subject Name, the 6th child of tbsCertificate
# ([0] version?, serial, sig-alg, issuer, validity, subject, ...).

HEX=""
LEN=0
HDR=0
TAG=""

byte_at() {
    # $1 = byte offset -> prints two hex chars
    printf '%s' "${HEX:$(($1 * 2)):2}"
}

# read_tlv <byte-offset>
# sets TAG (decimal), LEN (decimal), HDR (header bytes), NEXT (offset after)
read_tlv() {
    _o=$1
    _b=$((0x$(byte_at "$_o")))
    TAG=$_b
    _o=$((_o + 1))
    _l=$((0x$(byte_at "$_o")))
    _o=$((_o + 1))
    if [ "$_l" -lt 128 ]; then
        LEN=$_l
        HDR=2
        NEXT=$((_o + LEN))
    else
        _n=$((_l - 128))
        if [ "$_n" -eq 0 ] || [ "$_n" -gt 4 ]; then
            echo "hash-cert: unsupported length encoding" >&2
            return 1
        fi
        LEN=$((0x$(printf '%s' "${HEX:$((_o * 2)):$(($_n * 2))}")))
        HDR=$((2 + _n))
        NEXT=$((_o + LEN))
    fi
    return 0
}

# child walker is inlined in main() below

main() {
    PEM_OUT=""
    if [ "$1" = "--pem-out" ]; then
        [ -n "$2" ] || { echo "usage: hash-cert.sh [--pem-out FILE] <cert-file>" >&2; return 2; }
        PEM_OUT=$2
        shift 2
    fi
    [ -n "$1" ] || { echo "usage: hash-cert.sh [--pem-out FILE] <cert-file>" >&2; return 2; }
    [ -f "$1" ] || { echo "hash-cert: not found: $1" >&2; return 2; }
    _tmp=$(mktemp /tmp/hashcert.XXXXXX) || return 2
    _der="$_tmp.der"
    _subj="$_tmp.subj"
    # shellcheck disable=SC2064
    trap "rm -f '$_tmp' '$_der' '$_subj'" EXIT INT TERM

    if grep -q -- '-----BEGIN CERTIFICATE-----' "$1" 2>/dev/null; then
        # PEM armor (first cert if several): strip headers, base64-decode
        awk '/-----BEGIN CERTIFICATE-----/{f=1;next}/-----END CERTIFICATE-----/{f=0}f' "$1" \
            | base64 -d > "$_der" 2>/dev/null
    else
        # assume raw DER
        cp "$1" "$_der"
    fi
    [ -s "$_der" ] || { echo "hash-cert: could not decode: $1" >&2; return 1; }

    HEX=$(xxd -p "$_der" | tr -d '\n')
    [ -n "$HEX" ] || { echo "hash-cert: xxd failed" >&2; return 1; }

    # outer Certificate SEQUENCE
    read_tlv 0 || return 1
    [ "$TAG" -eq 48 ] || { echo "hash-cert: not a DER SEQUENCE" >&2; return 1; }
    _tbs_start=$HDR
    # tbsCertificate SEQUENCE (first child of outer)
    read_tlv "$_tbs_start" || return 1
    [ "$TAG" -eq 48 ] || { echo "hash-cert: tbsCertificate not found" >&2; return 1; }
    _tbs_val=$((_tbs_start + HDR))
    # children: [0] version? , serial, sig-alg, issuer, validity, subject
    _p=$_tbs_val
    read_tlv "$_p" || return 1
    if [ "$TAG" -eq 160 ]; then
        _p=$NEXT   # skip [0] EXPLICIT version
        read_tlv "$_p" || return 1
    fi
    # now at serial; subject is 4 elements further
    _i=0
    while [ "$_i" -lt 4 ]; do
        _p=$NEXT
        read_tlv "$_p" || return 1
        _i=$((_i + 1))
    done
    # after the loop TAG/LEN/HDR/NEXT already describe the subject Name
    [ "$TAG" -eq 48 ] || { echo "hash-cert: subject is not a Name SEQUENCE" >&2; return 1; }
    _subj_start=$_p
    _subj_len=$((HDR + LEN))
    printf '%s' "${HEX:$((_subj_start * 2)):$(($_subj_len * 2))}" \
        | xxd -r -p > "$_subj"
    _md5=$(md5sum < "$_subj" | cut -d' ' -f1)
    [ "${#_md5}" -eq 32 ] || { echo "hash-cert: md5sum failed" >&2; return 1; }
    # byte-swap first four bytes: openssl prints %08lx of little-endian ulong
    _b0=$(printf '%s' "$_md5" | cut -c1-2)
    _b1=$(printf '%s' "$_md5" | cut -c3-4)
    _b2=$(printf '%s' "$_md5" | cut -c5-6)
    _b3=$(printf '%s' "$_md5" | cut -c7-8)
    if [ -n "$PEM_OUT" ]; then
        {
            printf '%s\n' '-----BEGIN CERTIFICATE-----'
            base64 < "$_der" 2>/dev/null | fold -w 64
            printf '%s\n' '-----END CERTIFICATE-----'
        } > "$PEM_OUT" 2>/dev/null || { echo "hash-cert: cannot write $PEM_OUT" >&2; return 1; }
    fi
    printf '%s%s%s%s.0\n' "$_b3" "$_b2" "$_b1" "$_b0"
    return 0
}

main "$@"
