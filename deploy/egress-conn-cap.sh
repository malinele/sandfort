# sandfort egress connection cap: the host firewall part. Sourced by host-setup.sh, not run alone.
#
# The per-sandbox connection limit of the egress proxy covers only sandboxes with an egress
# allowlist. A sandbox on the open network (sf-net, bridge sf-br0) has no limit of its own, so
# one runaway sandbox could fill the host's shared conntrack table. This file adds one rule to
# SANDFORT-EGRESS, after the private-range rejects and before the final RETURN: a new flow
# (conntrack state NEW) from a sandbox address is sent to SANDFORT-CONNCAP once that address
# already holds SF_SANDBOX_CONN_LIMIT tracked flows. SANDFORT-CONNCAP logs (one line a minute,
# burst 5, host-wide, prefix "sandfort-conncap:"), then answers TCP with a reset (the sandbox
# sees "Connection refused") and everything else with ICMP admin-prohibited. REJECT, not DROP,
# so the client fails at once instead of retrying SYNs until its own timeout.
#
# Scope. The rule carries "-i" of the sandbox bridge (sf-br0), so by default it covers sf-net
# only. Image builds on docker0 and sandboxes on sf-egress-net (sf-br1) get no host cap unless
# the two opt-in knobs below are set: the egress proxy bounds only concurrent tunnels on sf-br1,
# not the rate of new flows or DNS packets to the sink, so without a knob neither bridge has a
# conntrack bound here. The key is the sandbox address: every sandbox has its own address on
# sf-net and MASQUERADE runs after FORWARD, so no address list is needed. TCP, UDP and ICMP flows
# count together, and IPv4 (mask 32) and IPv6 (mask 128) are counted separately. Half-open,
# closing and recent UDP flows (DNS included) count until conntrack expires them.
#
# SF_SANDBOX_CONN_LIMIT (environment only) is the limit: a whole number from 1 to 100000, default
# 512, empty means the default, 0 turns the cap off (the chain is then not referenced). Anything
# else dies before any rule is written. The kernel needs xt_connlimit, xt_limit and xt_LOG: a
# probe chain checks them before any real chain is touched (not in a dry run).
#
# Two more knobs (B23, environment only, both default to 0 = off, empty also means 0, same
# validation as above, so "0x10", "-1" and "100001" die before any rule is written):
#   SF_BUILD_CONN_LIMIT      image builds on the default bridge (docker0): one rule per family,
#                            in SANDFORT-EGRESS-BUILD (IPv4) and SANDFORT-EGRESS (IPv6, "-i" of
#                            the default bridge, which jumps into the shared IPv6 chain).
#   SF_ALLOWLIST_CONN_LIMIT  allowlist sandboxes on the egress bridge (sf-br1): one rule per
#                            family, plus a second IPv4 rule. IPv4 sits in
#                            SANDFORT-HOST-GUARD-PROXY (INPUT, where the flows to a proxy and a
#                            DNS sink on the host land) and in SANDFORT-EGRESS-PROXY (FORWARD,
#                            for a proxy at another address). A flow takes one path or the other,
#                            so it is counted once. IPv6 sits in SANDFORT-EGRESS-PROXY (the only
#                            IPv6 chain of that bridge). Each rule comes right after the
#                            ESTABLISHED,RELATED RETURN.
# Both send to the same SANDFORT-CONNCAP chain. The chains are declared in the restore ruleset,
# which empties and refills them, so a second run leaves each rule and each jump once. With both
# knobs unset the ruleset is the one the sf-br0 cap alone writes. A build cap can break
# pip-heavy builds, which open many connections from one container address.
#
# The chain and the rule are added to the ruleset that host-setup.sh loads with iptables-restore
# --noflush, together with SANDFORT-EGRESS, so the cap and the rejects arrive in one transaction.
#
# Needs from host-setup.sh: say, fail, rs_chain, rs_rule, DRY_RUN, EGRESS_CHAIN, SANDBOX_IFACE.

CONN_CAP_VAR="SF_SANDBOX_CONN_LIMIT"
BUILD_CAP_VAR="SF_BUILD_CONN_LIMIT"
ALLOW_CAP_VAR="SF_ALLOWLIST_CONN_LIMIT"
CONN_CAP_DEFAULT="512"
CONN_CAP_MAX="100000"
CONN_CAP_CHAIN="SANDFORT-CONNCAP"
CONN_CAP_PROBE_CHAIN="SANDFORT-CONNCAP-PROBE"
CONN_CAP=""  # the sf-br0 limit in force (set by resolve_conn_cap; 0 means off)
BUILD_CAP=0  # the docker0 build limit (SF_BUILD_CONN_LIMIT; 0 means off)
ALLOW_CAP=0  # the sf-br1 allowlist limit (SF_ALLOWLIST_CONN_LIMIT; 0 means off)
CC_VALUE=""  # result of cc_parse

# cc_parse NAME RAW: validate one limit (0 to CONN_CAP_MAX, no sign, no leading zero) into
# CC_VALUE. Dies with the variable name, before any rule is written.
cc_parse() {
    cc_raw="$2"
    cc_what="$1 must be a whole number from 0 to $CONN_CAP_MAX (0 turns the cap off)"
    case "$cc_raw" in
        "" | *[!0-9]*) fail "$cc_what: $cc_raw" ;;
    esac
    case "$cc_raw" in
        0) ;;
        0*) fail "$cc_what: $cc_raw" ;;
    esac
    [ "${#cc_raw}" -le 6 ] || fail "$cc_what: $cc_raw"
    [ "$cc_raw" -le "$CONN_CAP_MAX" ] || fail "$cc_what: $cc_raw"
    CC_VALUE="$cc_raw"
}

# resolve_conn_cap: set CONN_CAP, BUILD_CAP and ALLOW_CAP from the environment. Called before any
# rule is written, so a malformed value dies with nothing half-applied. Empty means the default
# (512 for the sandbox bridge, 0 for the two opt-in knobs).
resolve_conn_cap() {
    cc_parse "$CONN_CAP_VAR" "${SF_SANDBOX_CONN_LIMIT:-$CONN_CAP_DEFAULT}"
    CONN_CAP="$CC_VALUE"
    cc_parse "$BUILD_CAP_VAR" "${SF_BUILD_CONN_LIMIT:-0}"
    BUILD_CAP="$CC_VALUE"
    cc_parse "$ALLOW_CAP_VAR" "${SF_ALLOWLIST_CONN_LIMIT:-0}"
    ALLOW_CAP="$CC_VALUE"
}

# cc_any_cap: true when at least one of the three caps is on (the cap chain is then needed).
cc_any_cap() {
    [ "$CONN_CAP" != "0" ] || [ "$BUILD_CAP" != "0" ] || [ "$ALLOW_CAP" != "0" ]
}

# cc_probe_tool TOOL MASK: build a throwaway chain with the connlimit and LOG rules, then always
# remove it. True when the kernel accepted both rules.
cc_probe_tool() {
    cc_tool="$1"
    cc_mask="$2"
    cc_ok=1
    "$cc_tool" -F "$CONN_CAP_PROBE_CHAIN" >/dev/null 2>&1 || true
    "$cc_tool" -X "$CONN_CAP_PROBE_CHAIN" >/dev/null 2>&1 || true
    "$cc_tool" -N "$CONN_CAP_PROBE_CHAIN" || cc_ok=0
    "$cc_tool" -A "$CONN_CAP_PROBE_CHAIN" -m conntrack --ctstate NEW -m connlimit \
        --connlimit-above 1 --connlimit-mask "$cc_mask" --connlimit-saddr -j RETURN \
        || cc_ok=0
    "$cc_tool" -A "$CONN_CAP_PROBE_CHAIN" -m limit --limit 1/min --limit-burst 5 \
        -j LOG --log-prefix "sandfort-conncap:" || cc_ok=0
    "$cc_tool" -F "$CONN_CAP_PROBE_CHAIN" >/dev/null 2>&1 || true
    "$cc_tool" -X "$CONN_CAP_PROBE_CHAIN" >/dev/null 2>&1 || true
    [ "$cc_ok" = "1" ]
}

# probe_conn_cap: die before any flush when the kernel refuses the cap rules. Direct calls, not
# run: a dry run has nothing to probe and says so.
probe_conn_cap() {
    if ! cc_any_cap; then
        return 0
    fi
    if [ "$DRY_RUN" = "1" ]; then
        say "connlimit probe skipped (dry run)"
        return 0
    fi
    cc_fix="connlimit, limit or LOG rule refused by the kernel: run modprobe xt_connlimit"
    cc_fix="$cc_fix (and xt_limit, xt_LOG), or set $CONN_CAP_VAR=0 and leave $BUILD_CAP_VAR and"
    cc_fix="$cc_fix $ALLOW_CAP_VAR unset to run without a cap"
    cc_probe_tool iptables 32 || fail "iptables $cc_fix"
    if command -v ip6tables >/dev/null 2>&1; then
        cc_probe_tool ip6tables 128 || fail "ip6tables $cc_fix"
    fi
}

# cc_build_chain TOOL REJECT_TYPE: add the cap chain and its three rules to the ruleset that
# host-setup.sh loads atomically (rs_chain, rs_rule, rs_commit). Nothing is created or flushed here.
cc_build_chain() {
    cc_tool="$1"
    rs_chain "$cc_tool" "$CONN_CAP_CHAIN"
    rs_rule "$cc_tool" "$CONN_CAP_CHAIN" -m limit --limit 1/min --limit-burst 5 \
        -j LOG --log-prefix "sandfort-conncap: " --log-level warning
    rs_rule "$cc_tool" "$CONN_CAP_CHAIN" -p tcp -j REJECT --reject-with tcp-reset
    rs_rule "$cc_tool" "$CONN_CAP_CHAIN" -j REJECT --reject-with "$2"
}

# build_conn_cap_chains: the cap chain in each family that has its tool. Does nothing when off.
build_conn_cap_chains() {
    if ! cc_any_cap; then
        return 0
    fi
    cc_build_chain iptables icmp-admin-prohibited
    if command -v ip6tables >/dev/null 2>&1; then
        cc_build_chain ip6tables icmp6-adm-prohibited
    fi
}

# cc_rule TOOL CHAIN IFACE LIMIT MASK: one rule that counts new flows per source address arriving
# on IFACE. Nothing when the limit is 0 or the interface is empty (no default bridge).
cc_rule() {
    if [ "$4" = "0" ] || [ -z "$3" ]; then
        return 0
    fi
    rs_rule "$1" "$2" -i "$3" -m conntrack --ctstate NEW -m connlimit \
        --connlimit-above "$4" --connlimit-mask "$5" --connlimit-saddr \
        -j "$CONN_CAP_CHAIN"
}

# add_conn_cap TOOL CHAIN MASK: the cap rule of that chain. EGRESS gets the sandbox bridge rule
# (IPv6 also the build bridge rule, because docker0 jumps into the shared IPv6 chain), BUILD the
# build bridge rule, and the two proxy chains the allowlist bridge rule.
add_conn_cap() {
    case "$2" in
        "$EGRESS_CHAIN")
            cc_rule "$1" "$2" "$SANDBOX_IFACE" "$CONN_CAP" "$3"
            if [ "$1" = "ip6tables" ]; then
                cc_rule "$1" "$2" "$DEFAULT_BRIDGE_IFACE" "$BUILD_CAP" "$3"
            fi ;;
        "$BUILD_CHAIN") cc_rule "$1" "$2" "$DEFAULT_BRIDGE_IFACE" "$BUILD_CAP" "$3" ;;
        "$PROXY_CHAIN" | "$PROXY_HOST_CHAIN")
            cc_rule "$1" "$2" "${ALLOWLIST_IFACE:-}" "$ALLOW_CAP" "$3" ;;
    esac
}

# report_conn_cap: one summary line, plus the conntrack table size when the kernel exposes it,
# and one line per opt-in bridge cap that is on.
report_conn_cap() {
    if [ "$CONN_CAP" = "0" ]; then
        say "connection cap: off ($CONN_CAP_VAR=0)"
    else
        say "connection cap: $CONN_CAP tracked flows per sandbox address on $SANDBOX_IFACE" \
            "(IPv4 and IPv6 counted separately)"
        cc_dir="/proc/sys/net/netfilter"
        if [ -r "$cc_dir/nf_conntrack_max" ]; then
            cc_max="$(cat "$cc_dir/nf_conntrack_max" 2>/dev/null || true)"
            cc_used="$(cat "$cc_dir/nf_conntrack_count" 2>/dev/null || true)"
            say "conntrack: max ${cc_max:-unknown}, in use ${cc_used:-unknown}"
        fi
    fi
    if [ "$BUILD_CAP" != "0" ] && [ -n "$DEFAULT_BRIDGE_IFACE" ]; then
        say "build connection cap: $BUILD_CAP tracked flows per address on $DEFAULT_BRIDGE_IFACE"
    fi
    if [ "$ALLOW_CAP" != "0" ]; then
        say "allowlist connection cap: $ALLOW_CAP tracked flows per address on ${ALLOWLIST_IFACE:-}"
    fi
}
