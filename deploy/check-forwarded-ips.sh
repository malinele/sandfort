#!/bin/sh
# Print SANDFORT_FORWARDED_ALLOW_IPS from an env file and warn when it trusts every peer (B39).
#
#   sh deploy/check-forwarded-ips.sh [--strict] ENV_FILE
#
# uvicorn reads X-Forwarded-For only from a peer that SANDFORT_FORWARDED_ALLOW_IPS trusts. A
# caller that can reach the api port past the proxy and is trusted can send its own
# X-Forwarded-For and pick the client address the api sees. uvicorn 0.54 trusts every peer in two
# cases: the whole value is exactly "*", or an item is a range with a zero prefix ("0.0.0.0/0",
# "::/0"). The value is printed as it is. Both cases print one WARNING line and still exit 0,
# because a refusal would block the redeploy that sets the right value. With --strict they exit
# 2. A "*" inside a list is not a wildcard for uvicorn (it becomes a literal that never matches),
# so the value trusts only its other items: the script reports it on a WARNING line and exits 0
# in both modes. A missing variable prints "not set" and exits 0 (the api default is
# 127.0.0.1). An unreadable env file or an unknown option exits 1. The script only reads the
# file: it never writes it and never contacts a host, and deploy/redeploy-beta.sh runs it on the
# VM in the api step.

set -eu

VAR="SANDFORT_FORWARDED_ALLOW_IPS"
EXPECTED="10.0.2.2"
STRICT=0
ENV_FILE=""

for arg in "$@"; do
    case "$arg" in
        --strict) STRICT=1 ;;
        -*) echo "error: unknown option: $arg (only --strict is accepted)" >&2; exit 1 ;;
        *) ENV_FILE="$arg" ;;
    esac
done
if [ -z "$ENV_FILE" ] || [ ! -r "$ENV_FILE" ]; then
    echo "error: env file not readable: ${ENV_FILE:-<none given>}" >&2
    echo "usage: sh check-forwarded-ips.sh [--strict] ENV_FILE" >&2
    exit 1
fi

# The last assignment wins. Quotes and a carriage return are removed, then a trailing comment and
# the surrounding whitespace.
raw="$(grep "^$VAR=" "$ENV_FILE" | tail -n 1 | cut -d= -f2- || true)"
value="$(printf '%s' "$raw" | tr -d '"\047\r' | sed -e 's/#.*//' -e 's/^[[:space:]]*//' \
    -e 's/[[:space:]]*$//')"

if [ -z "$value" ]; then
    echo "$VAR: not set (the api default is 127.0.0.1)"
    exit 0
fi
echo "$VAR=$value"

EXPECTED_HINT="set it to $EXPECTED (see docs/operations.md, Behind a TLS-terminating proxy)"
trust_all=0
star_in_list=0
if [ "$value" = "*" ]; then
    echo "WARNING: $VAR is *; $EXPECTED_HINT"
    trust_all=1
else
    old_ifs="$IFS"
    set -f  # no filename expansion: an item may be a bare *
    IFS=","
    for item in $value; do
        item="$(printf '%s' "$item" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        case "$item" in
            "*") star_in_list=1 ;;
            */0)
                echo "WARNING: $VAR trusts every peer ($item); $EXPECTED_HINT"
                trust_all=1 ;;
        esac
    done
    IFS="$old_ifs"
    set +f
fi

if [ "$star_in_list" = "1" ]; then
    echo "WARNING: $VAR has a * inside a list; uvicorn does not trust every peer for it" \
        "(only the other items), $EXPECTED_HINT"
fi
if [ "$trust_all" = "1" ] && [ "$STRICT" = "1" ]; then
    exit 2
fi
exit 0
