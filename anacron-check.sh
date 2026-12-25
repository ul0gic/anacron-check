#!/bin/sh
# ============================================================================
# anacron-check: detect the anacron backdoor, CVE-2026-159651
# ============================================================================
#
# WHAT THIS IS
#   A read-only check for the malicious code added to the Debian anacron
#   package. A local user who has the one accepted payload can run it as root.
#   This script never runs anacron and does not change the checked machine.
#
# AFFECTED VERSIONS
#   Debian 2.3-46 through 2.3-53 (fixed in 2.3-53.1), Ubuntu 2.3-50ubuntu1
#
# WHAT IT CHECKS
#   1. The anacron binary, for the hidden hash that the backdoor carries
#   2. /tmp/anacron-* files, for the payload or signs that it was triggered
#   3. Docker and Podman containers, for the same binary and /tmp files
#   4. The dpkg logs, for an affected version that was installed in the past
#
# THREAT INTEL
#   Disclosure  https://www.openwall.com/lists/oss-security/2026/12/24/12
#   Payload     https://www.openwall.com/lists/oss-security/2026/12/24/24
#   CVE         https://www.cve.org/CVERecord?id=CVE-2026-159651
#
# EXIT CODES
#   0 not affected   1 affected   2 signs of use   3 check incomplete
#
# LIMITS
#   A clean result does not prove that the machine was never compromised.
#   An attacker can delete the files in /tmp, and old package logs expire.
#
# Usage: ./anacron-check.sh --help
# Source: https://github.com/ul0gic/anacron-check (MIT license)
# ============================================================================

LC_ALL=C
export LC_ALL

# Hash record hidden in the backdoored binary's error messages.
MARKER='AAAAAAABKCDX8ts7Ik86X-Q2VTTTxku_iT9TKb6r1pjTxl-5OWTQHS91c3Ivc2Jpbi9hbmFjcm9u'
# SHA-256 of the only payload the backdoor accepts (4096 bytes).
PAYLOAD_SHA256='d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d'
# Line the backdoor appends to the payload file once it has triggered.
USED='Message-ID:1_LbOyJPOl_kNlU008ZLv4k_Uym-q9aY08ZfuTlk0B0='
MAX_JOBS=10

usage() {
    cat <<'USAGE'
Usage: anacron-check.sh [--root DIR]            check this machine, or a mounted system
       anacron-check.sh [--sudo] HOST...        check hosts over SSH
       anacron-check.sh [--sudo] -f FILE        check hosts listed in FILE, one per line

  --sudo   use passwordless sudo on remote hosts, to read every file in /tmp
  --root   check a system mounted at DIR
  -h       show this help

Exit codes: 0 not affected, 1 affected, 2 signs of use, 3 check incomplete
USAGE
}

note() { printf '  %s\n' "$*"; }

# Search binary data on stdin. BusyBox grep stops at a NUL byte, so remove them.
has() { tr '\000' '\n' | grep -qF -e "$1"; }

# Look for the payload in the output of a command: LABEL COMMAND...
scan_payload() {
    label=$1; shift
    if "$@" 2>/dev/null | has "$USED"; then
        used=1
        note "TRIGGERED PAYLOAD FILE: $label"
    elif [ "$("$@" 2>/dev/null | head -c 4096 | sha256sum | cut -d' ' -f1)" = "$PAYLOAD_SHA256" ]; then
        used=1
        note "PAYLOAD FILE: $label"
    fi
}

# Print a file from a container. Nothing is unpacked to disk.
container_cat() { "$1" cp "$2" - | tar -xOf -; }

check_container_tmp() { # engine, container id
    # Lines from tar start with "N:". Any other line is an error from the engine.
    list=$({ "$1" cp "$2:/tmp" - | { tar -tf - 2>/dev/null || echo '!tar failed'; } | sed 's/^/N:/'; } 2>&1)
    err=$(printf '%s\n' "$list" | grep -v '^N:')
    case $err in
        '') ;;
        *"ould not find the file"* | *"o such file"* | *"could not be found"*) return ;;
        *) incomplete=1; note "$1: could not check /tmp in container $2"; return ;;
    esac
    if printf '%s\n' "$list" | grep -qxF 'N:!tar failed'; then
        incomplete=1
        note "$1: could not read /tmp in container $2"
    fi
    # Only plain names get through, so a hostile file name cannot do harm here.
    for name in $(printf '%s\n' "$list" |
        sed -n 's|^N:[./]*\(tmp/\)\{0,1\}\(anacron-[A-Za-z0-9._-]*\)$|\2|p'); do
        if ! "$1" cp "$2:/tmp/$name" - >/dev/null 2>&1; then
            incomplete=1
            note "$1: could not read /tmp/$name in container $2"
            continue
        fi
        scan_payload "/tmp/$name in $1 container $2" container_cat "$1" "$2:/tmp/$name"
    done
}

# Read the dpkg logs for the periods when an affected version was installed.
check_history() {
    set --
    for f in "$root"/var/log/dpkg.log "$root"/var/log/dpkg.log.*; do
        [ -f "$f" ] || continue
        case $f in
            *.gz) gzip -t "$f" 2>/dev/null ;;
            *) [ -r "$f" ] ;;
        esac || { incomplete=1; note "could not read $f"; continue; }
        set -- "$@" "$f"
    done
    if [ $# = 0 ]; then
        note "history: no readable dpkg logs"
        return
    fi
    history=$(for f in "$@"; do
        case $f in *.gz) gzip -dc "$f" ;; *) cat "$f" ;; esac
    done | sort -s -k1,2 | awk '
        function bad(v) { return v ~ /^2\.3-(4[6-9]|5[0-3])(\+b[0-9]+)?$/ || v == "2.3-50ubuntu1" }
        function begin(when, v) { if (!open) { open = 1; from = when; first = v }; last = v }
        function show(end) {
            print "AFFECTED VERSION " first (last == first ? "" : " to " last) ", installed " from ", " end
        }
        since == "" && /^[0-9]/ { since = $1 }
        # The install itself can be older than the logs, so also use the old version here.
        ($3 == "upgrade" || $3 == "remove") && $4 ~ /^anacron(:|$)/ && bad($5) { begin("on or before " $1, $5) }
        $3 == "status" && $5 ~ /^anacron(:|$)/ {
            if ($4 == "installed" && bad($6)) begin($1, $6)
            else if (open && ($4 == "installed" || $4 == "config-files" || $4 == "not-installed")) {
                show(($4 == "installed" ? "replaced " : "removed ") $1); open = 0; n++
            }
        }
        END {
            if (open) { show("no later change logged"); n++ }
            if (!n) print "no affected version in the dpkg logs" (since == "" ? "" : ", which start " since)
        }')
    case $history in *"AFFECTED VERSION"*) exposed=1 ;; esac
    printf '%s\n' "$history" | sed 's/^/  history: /'
}

check_local() {
    root=$1
    affected=0 used=0 incomplete=0 found=0 exposed=0

    os=$(sed -n 's/^PRETTY_NAME=//p' "$root/etc/os-release" 2>/dev/null | tr -d '"')
    note "os: ${os:-unknown}"

    version=
    if command -v dpkg-query >/dev/null 2>&1; then
        # shellcheck disable=SC2016  # dpkg-query expands these, not the shell
        version=$(dpkg-query --admindir="$root/var/lib/dpkg" -W \
            -f='${db:Status-Status} ${Version}' anacron 2>/dev/null |
            sed -n 's/^installed //p')
    fi
    note "package: ${version:-not installed, or not a dpkg system}"

    for bin in "$root/usr/sbin/anacron" "$root/sbin/anacron" "$root/usr/local/sbin/anacron"; do
        [ -e "$bin" ] || continue
        found=1
        if ! cat "$bin" >/dev/null 2>&1; then
            incomplete=1
            note "could not read $bin"
        elif has "$MARKER" <"$bin"; then
            affected=1
            note "BACKDOOR FOUND in $bin"
        else
            note "no backdoor marker in $bin"
        fi
    done
    [ "$found" = 1 ] || note "no anacron binary found"
    if [ -n "$version" ] && [ "$found" = 0 ]; then
        incomplete=1
        note "package is installed but its binary was not found"
    fi

    check_history

    # Traces of use. The attacker can delete these, so none is not proof of safety.
    for f in "$root"/tmp/anacron-*; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        if [ ! -r "$f" ]; then
            incomplete=1
            note "could not read $f (run as root)"
            continue
        fi
        scan_payload "$f" cat "$f"
    done

    if [ -z "$root" ]; then
        for engine in docker podman; do
            command -v "$engine" >/dev/null 2>&1 || continue
            if ! ids=$("$engine" ps -aq 2>/dev/null); then
                incomplete=1
                note "$engine: could not list containers (run as root?)"
                continue
            fi
            if ! command -v tar >/dev/null 2>&1; then
                incomplete=1
                note "$engine: tar is needed to check containers"
                continue
            fi
            n=0
            for id in $ids; do
                n=$((n + 1))
                res=$({ "$engine" cp "$id:/usr/sbin/anacron" - | has "$MARKER" && echo MARKER_HIT; } 2>&1)
                case $res in
                    *MARKER_HIT*) affected=1; note "BACKDOOR FOUND in $engine container $id" ;;
                    '' | *"ould not find the file"* | *"o such file"* | *"could not be found"*) ;;
                    *) incomplete=1; note "$engine: could not check container $id" ;;
                esac
                check_container_tmp "$engine" "$id"
            done
            note "$engine: checked $n container(s); images without a container are not checked"
        done
    fi

    if [ "$used" = 1 ]; then
        echo "RESULT: SIGNS OF USE - treat as root-compromised, isolate, keep evidence"
        return 2
    elif [ "$affected" = 1 ]; then
        echo "RESULT: AFFECTED - upgrade to a fixed version (Debian: 2.3-53.1) or remove anacron"
        return 1
    elif [ "$incomplete" = 1 ]; then
        echo "RESULT: INCOMPLETE - something could not be checked, see above"
        return 3
    elif [ "$exposed" = 1 ]; then
        echo "RESULT: NOT AFFECTED NOW - but the dpkg logs show an affected version was installed"
        return 0
    fi
    echo "RESULT: NOT AFFECTED"
    return 0
}

check_remote() {
    # Only trust the exit code if our own RESULT line came back with it.
    host=$1 out=$2 cmd='sh -s'
    [ "$use_sudo" = 1 ] && cmd='sudo -n sh -s'
    ssh -o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 \
        -o ServerAliveCountMax=6 -- "$host" "$cmd" <"$self" >"$out" 2>&1
    code=$?
    if ! grep -q '^RESULT: ' "$out"; then
        echo "RESULT: INCOMPLETE - could not run the check (ssh exit $code)" >>"$out"
        code=3
    fi
    echo "$code" >"$out.code"
}

main() {
    root='' use_sudo=0 file='' remote=0
    while [ $# -gt 0 ]; do
        case $1 in
            -h | --help) usage; return 0 ;;
            --sudo) use_sudo=1 ;;
            --root)
                [ -d "${2:-}" ] || { echo "--root needs a directory" >&2; return 3; }
                root=${2%/}; shift ;;
            -f)
                [ -r "${2:-}" ] || { echo "-f needs a readable file" >&2; return 3; }
                file=$2; remote=1; shift ;;
            -*) usage >&2; return 3 ;;
            *) break ;;
        esac
        shift
    done
    [ $# -gt 0 ] && remote=1

    if [ "$remote" = 0 ]; then
        [ "$use_sudo" = 0 ] || { echo "--sudo is for remote hosts; run this with sudo instead" >&2; return 3; }
        check_local "$root"
        return $?
    fi
    [ -z "$root" ] || { echo "--root cannot be used with hosts" >&2; return 3; }

    self=$0
    grep -q '^# anacron-check:' "$self" 2>/dev/null || {
        echo "save this script to a file before checking remote hosts" >&2; return 3; }
    if [ -n "$file" ]; then
        # shellcheck disable=SC2046  # one host per word is intended
        set -- "$@" $(sed 's/#.*//' "$file" | tr -d '\r')
    fi
    [ $# -gt 0 ] || { echo "no hosts given" >&2; return 3; }

    dir=$(mktemp -d) || return 3
    trap 'rm -rf "$dir"' EXIT
    trap 'exit 3' INT TERM
    i=0
    for h in "$@"; do
        i=$((i + 1))
        check_remote "$h" "$dir/$i" &
        [ $((i % MAX_JOBS)) -ne 0 ] || wait
    done
    wait

    i=0 any1=0 any2=0 any3=0
    for h in "$@"; do
        i=$((i + 1))
        printf '== %s\n' "$h"
        cat "$dir/$i"
        case $(cat "$dir/$i.code" 2>/dev/null) in
            0) ;;
            1) any1=1 ;;
            2) any2=1 ;;
            *) any3=1 ;;
        esac
    done
    printf '\nSummary\n'
    i=0
    for h in "$@"; do
        i=$((i + 1))
        printf '%-30s %s\n' "$h" "$(sed -n 's/^RESULT: //p' "$dir/$i" | tail -n 1)"
    done
    [ "$any2" = 0 ] || return 2
    [ "$any1" = 0 ] || return 1
    [ "$any3" = 0 ] || return 3
    return 0
}

main "$@"
exit $?
