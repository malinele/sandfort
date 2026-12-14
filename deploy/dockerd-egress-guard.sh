# sandfort dockerd egress guard: the host OUTPUT part. Sourced by host-setup.sh, not run alone.
#
# dockerd and containerd pull images for the platform. A registry, a redirect it sends or the token
# realm it names can point them at loopback, a private range, link-local (the cloud metadata
# service) or carrier-grade NAT space, which turns a pull into a request from the host itself
# (registry SSRF). This file adds SANDFORT-DOCKERD-OUT, jumped from OUTPUT for the cgroups of the
# two daemons ("-m cgroup --path", cgroup v2), and resets new TCP connections from them to those
# ranges. Rules, in order:
#   1. ESTABLISHED,RELATED          -> RETURN  replies and flows already admitted.
#   2. anything but tcp             -> RETURN  only TCP is guarded.
#   3. tcp port 53 to any address   -> RETURN  DNS over TCP. Any service on port 53 in a guarded
#      range stays reachable.
#   4. out of the default bridge and any br-+ interface -> RETURN  docker-proxy forwards published
#      ports to containers there. sf-br0 and sf-br1 get none: sandboxes publish no ports (the api
#      reaches them over the bridge), so rule 7 keeps dockerd off them, and their icc=false holds.
#   5. each SF_DOCKERD_GUARD_ALLOW CIDR -> RETURN
#   6. tcp to an address of the host itself ("-m addrtype --dst-type LOCAL", its public IPv4 or
#      global IPv6 too) -> REJECT with a tcp reset.
#   7. tcp to 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 and
#      100.64.0.0/10 -> REJECT with a tcp reset (IPv6: ::1/128, fc00::/7, fe80::/10, ::ffff:0:0/96).
# Everything else (a public registry) leaves the chain and OUTPUT goes on as before. Known limit:
# rule 4 lets dockerd reach containers on user-defined networks (br-+), such as the self-host api
# and Postgres.
#
# Restarts. "-m cgroup --path" is resolved to a cgroup when the jump is inserted. If a restart of
# docker or containerd recreates the cgroup, the jumps match nothing and the guard stops without a
# message (not yet checked on a host). Rerun host-setup.sh after every docker or containerd
# restart (node-setup.sh restarts docker, and so can a package upgrade).
#
# Variables, from the environment only (never from the env file):
#   SF_DOCKERD_GUARD          1 (default, empty also means 1) or 0 = off: no chain is written and
#                             OUTPUT jumps left by an earlier run are removed (the chain stays,
#                             with nothing jumping to it). Any other value dies before any rule.
#   SF_DOCKERD_GUARD_CGROUPS  space-separated cgroup v2 paths relative to /sys/fs/cgroup, default
#                             "system.slice/docker.service system.slice/containerd.service".
#   SF_DOCKERD_GUARD_ALLOW    comma-separated CIDRs (IPv4 or IPv6) let through: a private registry
#                             or mirror, an HTTP proxy the daemons use. A bad entry dies.
#
# Checks. A cgroup path missing under /sys/fs/cgroup dies (dry run: warns). When /sys/fs/cgroup is
# not a cgroup v2 mount (no cgroup.controllers, e.g. a hybrid host) that check is left to the probe.
# The probe, before any chain is touched (not in a dry run), adds a "-m cgroup --path" rule for
# each path to a throwaway chain, so the kernel itself confirms xt_cgroup and every path.
#
# The chain is declared in the restore ruleset host-setup.sh loads with iptables-restore --noflush,
# so a rerun empties and refills it in one transaction. The OUTPUT jumps are installed after the
# restore, old ones removed first, so a rerun leaves one jump per path and family.
#
# Needs from host-setup.sh: say, fail, run, rs_chain, rs_rule, remove_jumps, DRY_RUN,
# DEFAULT_BRIDGE_IFACE.

DG_CHAIN="SANDFORT-DOCKERD-OUT"
DG_PROBE_CHAIN="SANDFORT-DOCKERD-PROBE"
DG_CGROUP_ROOT="/sys/fs/cgroup"
DG_DEFAULT_CGROUPS="system.slice/docker.service system.slice/containerd.service"
DG_REJECT_V4="127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10"
DG_REJECT_V6="::1/128 fc00::/7 fe80::/10 ::ffff:0:0/96"
DOCKERD_GUARD=0  # 1 once resolve_dockerd_guard accepted SF_DOCKERD_GUARD (default on)
DG_CGROUPS=""  # validated cgroup paths
DG_ALLOW_V4=""  # validated IPv4 allow CIDRs
DG_ALLOW_V6=""  # validated IPv6 allow CIDRs

# dg_ipv4_cidr VALUE: true for a.b.c.d or a.b.c.d/len, each octet 0-255 and len 0-32.
dg_ipv4_cidr() {
    dg_addr="${1%/*}"
    dg_len=32
    case "$1" in */*) dg_len="${1#*/}" ;; esac
    case "$dg_len" in "" | *[!0-9]* | ??? | 0?*) return 1 ;; esac
    [ "$dg_len" -le 32 ] || return 1
    case "$dg_addr" in "" | *[!0-9.]* | .* | *. | *..*) return 1 ;; esac
    [ "$(printf '%s' "$dg_addr" | tr -cd . | wc -c)" -eq 3 ] || return 1
    for dg_octet in $(printf '%s' "$dg_addr" | tr . ' '); do
        case "$dg_octet" in ???? | 0?*) return 1 ;; esac
        [ "$dg_octet" -le 255 ] || return 1
    done
}

# dg_v6_groups PART: count the colon-separated groups of PART (one side of "::") in DG_GROUPS.
# False for an empty group, a group longer than 4 hex digits or a colon at either end.
dg_v6_groups() {
    DG_GROUPS=0
    [ -n "$1" ] || return 0
    case "$1" in :* | *: | *::*) return 1 ;; esac
    dg_ifs="$IFS"
    IFS=:
    for dg_group in $1; do
        case "$dg_group" in "" | ?????*) IFS="$dg_ifs"; return 1 ;; esac
        DG_GROUPS=$((DG_GROUPS + 1))
    done
    IFS="$dg_ifs"
}

# dg_ipv6_cidr VALUE: true for an IPv6 address with an optional /len (0-128): groups of 1 to 4 hex
# digits, exactly 8 of them, or at most 7 around one "::". The dotted IPv4 tail form is refused.
dg_ipv6_cidr() {
    dg_addr="${1%/*}"
    dg_len=128
    case "$1" in */*) dg_len="${1#*/}" ;; esac
    case "$dg_len" in "" | *[!0-9]* | ???? | 0?*) return 1 ;; esac
    [ "$dg_len" -le 128 ] || return 1
    case "$dg_addr" in *:*) ;; *) return 1 ;; esac
    case "$dg_addr" in *[!0-9A-Fa-f:]* | *:::* | *::*::*) return 1 ;; esac
    case "$dg_addr" in
        *::*)
            dg_v6_groups "${dg_addr%%::*}" || return 1
            dg_head="$DG_GROUPS"
            dg_v6_groups "${dg_addr#*::}" || return 1
            [ $((dg_head + DG_GROUPS)) -le 7 ]
            ;;
        *) dg_v6_groups "$dg_addr" && [ "$DG_GROUPS" -eq 8 ] ;;
    esac
}

# dg_parse_allow RAW: split SF_DOCKERD_GUARD_ALLOW into DG_ALLOW_V4 and DG_ALLOW_V6.
dg_parse_allow() {
    [ -n "$1" ] || return 0
    dg_rest="$1,"
    while [ -n "$dg_rest" ]; do
        dg_item="$(printf '%s' "${dg_rest%%,*}" | tr -d ' \t')"
        dg_rest="${dg_rest#*,}"
        if dg_ipv4_cidr "$dg_item"; then
            DG_ALLOW_V4="${DG_ALLOW_V4:+$DG_ALLOW_V4 }$dg_item"
        elif dg_ipv6_cidr "$dg_item"; then
            DG_ALLOW_V6="${DG_ALLOW_V6:+$DG_ALLOW_V6 }$dg_item"
        else
            fail "SF_DOCKERD_GUARD_ALLOW entry is not an IPv4 or IPv6 CIDR: '$dg_item'"
        fi
    done
}

# dg_check_cgroup PATH: validate one path and check that it exists under DG_CGROUP_ROOT.
dg_check_cgroup() {
    case "$1" in
        /* | *[!A-Za-z0-9_.@:/\\-]* | ../* | */../* | */.. | ..)
            fail "SF_DOCKERD_GUARD_CGROUPS entry must be a cgroup path relative to" \
                "$DG_CGROUP_ROOT: '$1'" ;;
    esac
    [ -d "$DG_CGROUP_ROOT/$1" ] && return 0
    if [ "$DRY_RUN" = "1" ]; then
        say "warning: cgroup $DG_CGROUP_ROOT/$1 does not exist (dry run)"
    elif [ -r "$DG_CGROUP_ROOT/cgroup.controllers" ]; then
        fail "cgroup $DG_CGROUP_ROOT/$1 does not exist: set SF_DOCKERD_GUARD_CGROUPS to the" \
            "cgroups of dockerd and containerd (systemctl status docker containerd), or" \
            "SF_DOCKERD_GUARD=0 to run without the dockerd egress guard"
    fi
}

# resolve_dockerd_guard: read and validate the three variables before any rule is written.
resolve_dockerd_guard() {
    case "${SF_DOCKERD_GUARD:-1}" in
        1) DOCKERD_GUARD=1 ;;
        0) DOCKERD_GUARD=0; return 0 ;;
        *) fail "SF_DOCKERD_GUARD must be 1 (on, the default) or 0 (off): $SF_DOCKERD_GUARD" ;;
    esac
    dg_parse_allow "${SF_DOCKERD_GUARD_ALLOW:-}"
    set -f  # split the path list on spaces without expanding a glob in it
    for dg_path in ${SF_DOCKERD_GUARD_CGROUPS:-$DG_DEFAULT_CGROUPS}; do
        dg_check_cgroup "$dg_path"
        DG_CGROUPS="${DG_CGROUPS:+$DG_CGROUPS }$dg_path"
    done
    set +f
}

# dg_probe_tool TOOL: a throwaway chain with one cgroup rule per path, always removed again.
dg_probe_tool() {
    dg_tool="$1"
    dg_ok=1
    "$dg_tool" -F "$DG_PROBE_CHAIN" >/dev/null 2>&1 || true
    "$dg_tool" -X "$DG_PROBE_CHAIN" >/dev/null 2>&1 || true
    "$dg_tool" -N "$DG_PROBE_CHAIN" || dg_ok=0
    for dg_path in $DG_CGROUPS; do
        "$dg_tool" -A "$DG_PROBE_CHAIN" -m cgroup --path "$dg_path" -j RETURN || dg_ok=0
    done
    "$dg_tool" -F "$DG_PROBE_CHAIN" >/dev/null 2>&1 || true
    "$dg_tool" -X "$DG_PROBE_CHAIN" >/dev/null 2>&1 || true
    [ "$dg_ok" = "1" ]
}

# probe_dockerd_guard: die before any flush when the kernel refuses the cgroup match. Direct calls,
# not run: a dry run has nothing to probe and says so.
probe_dockerd_guard() {
    [ "$DOCKERD_GUARD" = "1" ] || return 0
    if [ "$DRY_RUN" = "1" ]; then
        say "cgroup match probe skipped (dry run)"
        return 0
    fi
    dg_fix="refused '-m cgroup --path' for $DG_CGROUPS: the dockerd egress guard needs cgroup v2"
    dg_fix="$dg_fix and the xt_cgroup module (modprobe xt_cgroup) and paths that exist; set"
    dg_fix="$dg_fix SF_DOCKERD_GUARD_CGROUPS, or SF_DOCKERD_GUARD=0 to run without the guard"
    dg_probe_tool iptables || fail "iptables $dg_fix"
    if command -v ip6tables >/dev/null 2>&1; then
        dg_probe_tool ip6tables || fail "ip6tables $dg_fix"
    fi
}

# dg_build_chain TOOL REJECT_RANGES ALLOW_CIDRS: the chain and its rules in TOOL's ruleset.
dg_build_chain() {
    dg_tool="$1"
    rs_chain "$dg_tool" "$DG_CHAIN"
    rs_rule "$dg_tool" "$DG_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    rs_rule "$dg_tool" "$DG_CHAIN" ! -p tcp -j RETURN
    rs_rule "$dg_tool" "$DG_CHAIN" -p tcp --dport 53 -j RETURN
    for dg_iface in "$DEFAULT_BRIDGE_IFACE" "br-+"; do
        [ -n "$dg_iface" ] || continue
        rs_rule "$dg_tool" "$DG_CHAIN" -o "$dg_iface" -j RETURN
    done
    for dg_cidr in $3; do
        rs_rule "$dg_tool" "$DG_CHAIN" -d "$dg_cidr" -j RETURN
    done
    rs_rule "$dg_tool" "$DG_CHAIN" -p tcp -m addrtype --dst-type LOCAL \
        -j REJECT --reject-with tcp-reset
    for dg_range in $2; do
        rs_rule "$dg_tool" "$DG_CHAIN" -p tcp -d "$dg_range" -j REJECT --reject-with tcp-reset
    done
}

# build_dockerd_guard_chains: the chain in each family that has its tool (before rs_commit).
build_dockerd_guard_chains() {
    [ "$DOCKERD_GUARD" = "1" ] || return 0
    dg_build_chain iptables "$DG_REJECT_V4" "$DG_ALLOW_V4"
    if command -v ip6tables >/dev/null 2>&1; then
        dg_build_chain ip6tables "$DG_REJECT_V6" "$DG_ALLOW_V6"
    fi
}

# install_dockerd_guard_jumps: one OUTPUT jump per cgroup path and family (after rs_commit). Old
# jumps go first, also when the guard is off, so SF_DOCKERD_GUARD=0 turns an installed guard off.
install_dockerd_guard_jumps() {
    for dg_tool in iptables ip6tables; do
        command -v "$dg_tool" >/dev/null 2>&1 || continue
        remove_jumps OUTPUT "$DG_CHAIN" "$dg_tool"
        [ "$DOCKERD_GUARD" = "1" ] || continue
        for dg_path in $DG_CGROUPS; do
            run "$dg_tool" -I OUTPUT 1 -m cgroup --path "$dg_path" -j "$DG_CHAIN"
        done
    done
}

# report_dockerd_guard: one summary line when the guard is on.
report_dockerd_guard() {
    [ "$DOCKERD_GUARD" = "1" ] || return 0
    dg_allowed="$DG_ALLOW_V4${DG_ALLOW_V4:+${DG_ALLOW_V6:+ }}$DG_ALLOW_V6"
    say "dockerd egress guard: tcp from $DG_CGROUPS to the host's own, loopback, private," \
        "link-local and CGNAT addresses is reset (allowed: ${dg_allowed:-none}); rerun this" \
        "script after every docker or containerd restart"
}
