#!/bin/sh
# sandfort Kata guest thread cap (B14 98c): puts "sysctl.kernel.threads-max=N" into the
# kernel_params line of a Kata configuration.toml, so a microvm sandbox gets a limit on
# threads in its guest kernel.
#
#   sh deploy/kata-guest-limits.sh                       # dry run: print the diff, change nothing
#   sudo sh deploy/kata-guest-limits.sh --apply          # write it (keeps a .bak copy)
#   sh deploy/kata-guest-limits.sh --config PATH --threads-max 8192 [--apply]
#
# Why. On the microvm tier the Docker pids limit does not reach the guest, and an nproc ulimit
# is not enforced for root there, so a fork loop in the guest is bounded by nothing but the VM
# itself (docs/isolation-tiers.md, "Process limits per tier"). The Linux kernel refuses fork and
# clone with EAGAIN once the number of threads reaches kernel.threads-max, root included. This
# script sets that value on the guest kernel command line.
#
# What is not known. Whether the guest init of the installed Kata version applies sysctl.*
# parameters from the kernel command line has not been measured. The docker-marked case
# test_microvm_tier_kata_threads_max_stops_the_fork_loop_with_eagain_and_the_vm_survives in
# tests/test_docker_kata_threads_max_b14.py measures it on a host that has the kata runtime. Set
# SANDFORT_KATA_THREADS_MAX to the applied value there and a guest that ignores it fails the case.
# Until that case passes there, no text may claim a guest process cap on microvm, and a pass
# covers the 2 GiB size only (the 512 MiB default size is recorded, not asserted).
#
# Behaviour.
#   - --config PATH  the Kata configuration (default /etc/kata-containers/configuration.toml,
#                    the KATA_CONFIG default of deploy/node-setup.sh).
#   - --threads-max N  a whole number from 512 to 4194304 (default 4096), no leading zero.
#   - The kernel_params line must exist exactly once, as a double-quoted string without
#     backslashes (a trailing comment is kept). Anything else exits 1 with the file unchanged.
#   - An existing sysctl.kernel.threads-max entry is replaced where it stands, repeats are
#     dropped, and every other entry is kept. The guest kernel also accepts the spellings
#     sysctl/kernel/threads-max and sysctl.kernel/threads-max and lets the last entry win, so
#     all of them count as the same entry. The rest of the file is not touched.
#   - Dry run is the default. --apply writes through a temp file and a rename, after copying
#     the file to PATH.bak (PATH.bak.1, PATH.bak.2 and so on when a copy already exists, so the
#     first original is never lost). A symlink at PATH is replaced by a regular file, the file
#     it pointed to is not changed, and PATH.bak is then a copy of the symlink. node-setup.sh
#     keeps a regular file at PATH across Kata upgrades instead of relinking it, so after an
#     upgrade restore the link and run this script again (the note it prints says how).
#   - With --apply the edited file is built in the directory of PATH, not in TMPDIR, so the
#     bytes that were diffed are the bytes that are renamed into place.
#   - --apply on a path under /etc needs root and exits 1 without it.
#   - Nothing is restarted. The script prints the commands to run next.
#
# Exit codes: 0 done or nothing to do, 1 the file cannot be edited or root is missing, 2 bad
# usage or a bad value.

set -eu

DEFAULT_CONFIG="/etc/kata-containers/configuration.toml"
DEFAULT_THREADS_MAX="4096"
THREADS_MIN="512"
THREADS_CEIL="4194304"
TOKEN="sysctl.kernel.threads-max"

CONFIG="$DEFAULT_CONFIG"
THREADS_MAX="$DEFAULT_THREADS_MAX"
APPLY=0
NEW_FILE=""

say() { printf 'kata-guest-limits: %s\n' "$*"; }
die() { printf 'kata-guest-limits: ERROR: %s\n' "$*" >&2; exit 1; }
trap '[ -z "$NEW_FILE" ] || rm -f "$NEW_FILE"' EXIT

usage() {
    cat <<EOF
usage: kata-guest-limits.sh [--config PATH] [--threads-max N] [--apply]
  --config PATH      Kata configuration.toml (default $DEFAULT_CONFIG)
  --threads-max N    guest kernel.threads-max, $THREADS_MIN to $THREADS_CEIL (default $DEFAULT_THREADS_MAX)
  --apply            write the change (keeps a .bak copy); without it the script only prints the diff
  -h, --help         this text
Nothing is restarted. The commands to run next are printed after --apply.
EOF
}

usage_error() {
    printf 'kata-guest-limits: %s\n' "$1" >&2
    usage >&2
    exit 2
}

valid_threads_max() {
    case "$1" in
        "" | *[!0-9]* | 0*) return 1 ;;
    esac
    [ "${#1}" -le 7 ] || return 1
    [ "$1" -ge "$THREADS_MIN" ] && [ "$1" -le "$THREADS_CEIL" ]
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --config)
                [ $# -ge 2 ] || usage_error "--config needs a path"
                CONFIG="$2"
                shift 2
                ;;
            --threads-max)
                [ $# -ge 2 ] || usage_error "--threads-max needs a number"
                THREADS_MAX="$2"
                shift 2
                ;;
            --apply)
                APPLY=1
                shift
                ;;
            -h | --help)
                usage
                exit 0
                ;;
            *)
                usage_error "unknown option: $1"
                ;;
        esac
    done
    valid_threads_max "$THREADS_MAX" ||
        usage_error "--threads-max must be a whole number from $THREADS_MIN to $THREADS_CEIL without a leading zero: $THREADS_MAX"
    [ -n "$CONFIG" ] || usage_error "--config needs a path"
}

# Whether the path, as written or with its directory resolved, is under /etc.
under_etc() {
    case "$1" in
        /etc/*) return 0 ;;
    esac
    ue_dir=$(dirname -- "$1")
    ue_real=$(cd "$ue_dir" 2>/dev/null && pwd -P) || return 1
    case "$ue_real/" in
        /etc/* | /private/etc/*) return 0 ;;
    esac
    return 1
}

check_apply_rights() {
    [ "$APPLY" -eq 1 ] || return 0
    if under_etc "$CONFIG" && [ "$(id -u)" != "0" ]; then
        die "--apply on $CONFIG needs root: run it with sudo"
    fi
}

check_readable() {
    [ -f "$CONFIG" ] || die "config file not found or not a file: $CONFIG"
    [ -r "$CONFIG" ] || die "config file is not readable: $CONFIG"
}

# edit_to FILE: write the edited configuration to FILE. awk exits 3 when there is no active
# kernel_params line, 4 when there are several, 5 when the one line is not a plain
# double-quoted string.
edit_to() {
    et_rc=0
    awk -v token="$TOKEN" -v want="$TOKEN=$THREADS_MAX" '
    # The guest kernel takes sysctl.kernel.threads-max, sysctl/kernel/threads-max and mixed
    # spellings like sysctl.kernel/threads-max as the same setting, and the last one wins.
    function is_ours(tok,    name) {
        name = tok
        if (index(name, "=")) name = substr(name, 1, index(name, "=") - 1)
        if (name !~ /^sysctl[.\/]/) return 0
        gsub("/", ".", name)
        return name == token
    }
    function edit(val,    parts, n, i, tok, out, seen, hits, exact) {
        n = split(val, parts, /[ \t]+/)
        out = ""; seen = 0; hits = 0; exact = 0
        for (i = 1; i <= n; i++) {
            tok = parts[i]
            if (tok == "") continue
            if (is_ours(tok)) {
                hits++
                if (tok == want) exact = 1
                if (seen) continue
                seen = 1
                tok = want
            }
            out = out (out == "" ? "" : " ") tok
        }
        if (!seen) out = out (out == "" ? "" : " ") want
        if (hits == 1 && exact) return val
        return out
    }
    {
        line = $0
        if (match(line, /^[ \t]*kernel_params[ \t]*=/)) {
            found++
            head = substr(line, 1, RLENGTH)
            rest = substr(line, RLENGTH + 1)
            if (!match(rest, /^[ \t]*"[^"\\]*"/)) { bad = 1; print line; next }
            quoted = substr(rest, 1, RLENGTH)
            tail = substr(rest, RLENGTH + 1)
            if (tail !~ /^[ \t]*(#.*)?$/) { bad = 1; print line; next }
            q = index(quoted, "\"")
            val = substr(quoted, q + 1, length(quoted) - q - 1)
            print head substr(quoted, 1, q) edit(val) "\"" tail
            next
        }
        print line
    }
    END {
        if (found == 0) exit 3
        if (found > 1) exit 4
        if (bad) exit 5
    }' "$CONFIG" >"$1" || et_rc=$?
    case "$et_rc" in
        0) return 0 ;;
        3) die "$CONFIG has no active kernel_params line (a commented one does not count); add one to the hypervisor section first" ;;
        4) die "$CONFIG has more than one active kernel_params line; edit it by hand" ;;
        5) die "the kernel_params line in $CONFIG is not a plain double-quoted string (no single quotes, no backslashes); edit it by hand" ;;
        *) die "awk failed with status $et_rc while reading $CONFIG" ;;
    esac
}

show_diff() {
    diff -u -L "$CONFIG" -L "$CONFIG (new)" "$CONFIG" "$NEW_FILE" || true
}

backup_name() {
    bn="$CONFIG.bak"
    bn_n=0
    while [ -e "$bn" ] || [ -L "$bn" ]; do
        bn_n=$((bn_n + 1))
        bn="$CONFIG.bak.$bn_n"
    done
    printf '%s' "$bn"
}

apply_change() {
    bak=$(backup_name)
    cp -Pp "$CONFIG" "$bak" || die "cannot write the backup $bak"
    if [ -L "$CONFIG" ]; then
        say "note: $CONFIG is a symlink to $(readlink "$CONFIG"); it is replaced by a regular file and the target is not changed"
        say "note: node-setup.sh keeps a regular file at $CONFIG across Kata upgrades. After an upgrade restore the link with: mv $bak $CONFIG (or remove $CONFIG and run node-setup.sh), then run this script again"
    fi
    mv -f "$NEW_FILE" "$CONFIG" || die "cannot replace $CONFIG (the backup is $bak)"
    NEW_FILE=""
    say "wrote $TOKEN=$THREADS_MAX into kernel_params of $CONFIG, backup: $bak"
}

print_next_steps() {
    cat <<EOF
kata-guest-limits: nothing was restarted. A microvm sandbox boots its guest kernel with the
command line from this file when its VM starts, so a running one keeps the old line until it is
stopped and started again (inferred from how the file is read, not measured):
    sandfort sandbox stop <sandbox-id> && sandfort sandbox start <sandbox-id>
If a new microvm sandbox still shows the old value, restart Docker (this stops running
containers unless live-restore is on):
    sudo systemctl restart docker
Check inside a microvm sandbox: cat /proc/sys/kernel/threads-max (expect $THREADS_MAX).
Whether the guest applies the entry is measured by the docker-marked test
test_microvm_tier_kata_threads_max_stops_the_fork_loop_with_eagain_and_the_vm_survives in
tests/test_docker_kata_threads_max_b14.py.
EOF
}

# NEW_FILE holds the edited configuration. With --apply it is created next to the config, with
# the mode and owner of the config, and is the very file that is renamed into place. TMPDIR is
# not used then, so another account cannot swap the file between the diff and the rename. A dry
# run writes nothing to the config, so it keeps the ordinary temp directory.
make_new_file() {
    if [ "$APPLY" -eq 1 ]; then
        nf_dir=$(dirname -- "$CONFIG")
        NEW_FILE=$(mktemp "$nf_dir/.kata-guest-limits.XXXXXX") || die "cannot create a temp file in $nf_dir"
        cp -p "$CONFIG" "$NEW_FILE" || die "cannot copy the mode of $CONFIG to $NEW_FILE"
    else
        NEW_FILE=$(mktemp "${TMPDIR:-/tmp}/kata-guest-limits.XXXXXX") || die "cannot create a temp file"
    fi
}

main() {
    parse_args "$@"
    check_apply_rights
    check_readable
    make_new_file
    edit_to "$NEW_FILE"
    if cmp -s "$CONFIG" "$NEW_FILE"; then
        say "already set: $TOKEN=$THREADS_MAX is in kernel_params of $CONFIG, nothing to change"
        return 0
    fi
    show_diff
    if [ "$APPLY" -eq 0 ]; then
        say "dry run: $CONFIG is not changed. Run again with --apply to write this change."
        return 0
    fi
    apply_change
    print_next_steps
}

main "$@"
