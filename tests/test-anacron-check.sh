#!/bin/sh
# ============================================================================
# Tests for anacron-check.sh (CVE-2026-159651)
# ============================================================================
# Uses harmless files and fake ssh and docker commands. Contains no exploit
# code and no working payload, and contacts no other machine.
#
# Usage: tests/test-anacron-check.sh [shell command]     for example: tests/test-anacron-check.sh "busybox sh"
# ============================================================================
here=$(cd "$(dirname "$0")/.." && pwd)
sh_cmd=${1:-sh}
script=$here/anacron-check.sh
t=$(mktemp -d) || exit 1
trap 'rm -rf "$t"' EXIT
fails=0

marker=$(sed -n "s/^MARKER='\(.*\)'/\1/p" "$script")
used=$(sed -n "s/^USED='\(.*\)'/\1/p" "$script")

expect() { # name, wanted exit code, wanted text, command...
    name=$1 want=$2 text=$3; shift 3
    out=$("$@" 2>&1); got=$?
    if [ "$got" = "$want" ] && printf '%s\n' "$out" | grep -qF -e "$text"; then
        echo "ok   $name"
    else
        echo "FAIL $name (exit $got, wanted $want)"; printf '%s\n' "$out"; fails=1
    fi
}
mkroot() { mkdir -p "$t/$1/usr/sbin" "$t/$1/tmp" "$t/$1/etc"; }
# shellcheck disable=SC2329,SC2086  # called through expect; sh_cmd may be two words
check() { $sh_cmd "$script" "$@"; }

mkroot none
mkroot clean; printf 'ELF\000clean\000' >"$t/clean/usr/sbin/anacron"
mkroot bad; printf 'ELF\000x\000%s\000y' "$marker" >"$t/bad/usr/sbin/anacron"
mkroot used; printf 'junk\000%s\n' "$used" >"$t/used/tmp/anacron-abcDEF1"
mkroot mail; echo 'From: Anacron <root>' >"$t/mail/tmp/anacron-abcDEF1"
mkroot 'with space'; cp "$t/bad/usr/sbin/anacron" "$t/with space/usr/sbin/anacron"

expect 'no anacron' 0 'RESULT: NOT AFFECTED' check --root "$t/none"
expect 'clean binary' 0 'RESULT: NOT AFFECTED' check --root "$t/clean"
expect 'backdoored binary' 1 'RESULT: AFFECTED' check --root "$t/bad"
expect 'path with a space' 1 'RESULT: AFFECTED' check --root "$t/with space"
expect 'triggered payload file' 2 'RESULT: SIGNS OF USE' check --root "$t/used"
expect 'ordinary anacron mail file' 0 'RESULT: NOT AFFECTED' check --root "$t/mail"

# The real payload is unknown, so test the hash path with a stand-in.
mkroot payload
head -c 4096 /dev/zero | tr '\000' A >"$t/payload/tmp/anacron-abcDEF1"
sum=$(sha256sum <"$t/payload/tmp/anacron-abcDEF1" | cut -d' ' -f1)
sed "s/^PAYLOAD_SHA256=.*/PAYLOAD_SHA256='$sum'/" "$script" >"$t/patched.sh"
# shellcheck disable=SC2086  # sh_cmd may be two words
expect 'untriggered payload file' 2 'PAYLOAD FILE' $sh_cmd "$t/patched.sh" --root "$t/payload"

# Package history
logs() { mkroot "$1"; mkdir -p "$t/$1/var/log"; cat >"$t/$1/var/log/${2:-dpkg.log}"; }
logs h_clean <<'LOG'
2026-01-05 10:00:00 status installed anacron:amd64 2.3-43
2026-01-06 10:00:00 status installed anacron-extra:amd64 2.3-50
2026-01-07 10:00:00 status installed other:amd64 2.3-50
LOG
logs h_span <<'LOG'
2026-04-01 10:00:00 upgrade anacron:amd64 2.3-50 2.3-53
2026-04-01 10:00:01 status installed anacron:amd64 2.3-53
2026-12-24 10:00:00 upgrade anacron:amd64 2.3-53 2.3-53.1
2026-12-24 10:00:01 status installed anacron:amd64 2.3-53.1
LOG
logs h_span dpkg.log.1 <<'LOG'
2026-03-02 10:00:00 status installed anacron:amd64 2.3-50
LOG
gzip "$t/h_span/var/log/dpkg.log.1"
logs h_old <<'LOG'
2026-12-24 10:00:00 remove anacron:amd64 2.3-50ubuntu1 <none>
2026-12-24 10:00:00 status installed anacron:amd64 2.3-50ubuntu1
2026-12-24 10:00:00 status config-files anacron:amd64 2.3-50ubuntu1
2026-12-24 10:00:01 purge anacron:amd64 2.3-50ubuntu1 <none>
2026-12-24 10:00:01 status not-installed anacron:amd64 <none>
LOG
logs h_bad </dev/null; cp "$t/bad/usr/sbin/anacron" "$t/h_bad/usr/sbin/"
echo '2026-03-02 10:00:00 status installed anacron:amd64 2.3-53+b1' >"$t/h_bad/var/log/dpkg.log"
logs h_corrupt dpkg.log.2.gz <<'LOG'
not gzip
LOG
expect 'history without an affected version' 0 'no affected version in the dpkg logs, which start 2026-01-05' check --root "$t/h_clean"
expect 'history across a rotated log' 0 'AFFECTED VERSION 2.3-50 to 2.3-53, installed 2026-03-02, replaced 2026-12-24' check --root "$t/h_span"
expect 'past exposure is in the result' 0 'RESULT: NOT AFFECTED NOW' check --root "$t/h_span"
expect 'install older than the logs' 0 'AFFECTED VERSION 2.3-50ubuntu1, installed on or before 2026-12-24, removed 2026-12-24' check --root "$t/h_old"
expect 'history does not hide a current backdoor' 1 'RESULT: AFFECTED' check --root "$t/h_bad"
expect 'history with a rebuilt package' 1 'AFFECTED VERSION 2.3-53+b1, installed 2026-03-02, no later change' check --root "$t/h_bad"
expect 'corrupt log' 3 'RESULT: INCOMPLETE' check --root "$t/h_corrupt"

if [ "$(id -u)" != 0 ]; then
    mkroot locked; cp "$t/clean/usr/sbin/anacron" "$t/locked/usr/sbin/"; chmod 000 "$t/locked/usr/sbin/anacron"
    expect 'unreadable binary' 3 'RESULT: INCOMPLETE' check --root "$t/locked"
fi

mkdir "$t/bin"
cat >"$t/bin/ssh" <<'SSH'
#!/bin/sh
while [ "$1" != -- ]; do shift; done
case $2 in
    good) echo '  os: test'; echo 'RESULT: NOT AFFECTED'; exit 0 ;;
    bad) echo 'RESULT: AFFECTED'; exit 1 ;;
    used) echo 'RESULT: SIGNS OF USE'; exit 2 ;;
    noshell) echo 'sh: not recognized'; exit 1 ;;
    zero) exit 0 ;;
    *) echo 'connection refused' >&2; exit 255 ;;
esac
SSH
chmod +x "$t/bin/ssh"
PATH=$t/bin:$PATH; export PATH
printf 'good # comment\n\n# skip\r\ngood\r\n' >"$t/hosts"
expect 'remote clean' 0 'NOT AFFECTED' check good
expect 'remote affected' 1 'AFFECTED' check good bad down
expect 'remote signs of use wins' 2 'SIGNS OF USE' check bad used down
expect 'remote unreachable' 3 'ssh exit 255' check good down
expect 'remote exit 1 without a result is not affected' 3 'INCOMPLETE' check noshell
expect 'remote exit 0 without a result is not clean' 3 'INCOMPLETE' check zero
expect 'hosts file' 0 'NOT AFFECTED' check -f "$t/hosts"
expect 'more hosts than one batch' 1 'AFFECTED' check good good good good good good good good good good good bad
expect 'bad option' 3 'Usage' check --nope

cat >"$t/bin/docker" <<'DOCKER'
#!/bin/sh
case $1 in
    ps) [ "$FAKE" = noperm ] && exit 1; echo c1 ;;
    cp) case $2 in
            c1:/tmp)
                [ "$FAKE" != tmpbroken ] || { echo 'daemon error' >&2; exit 1; }
                [ "$FAKE" != tmpgarbage ] || { echo 'not a tar'; exit 0; }
                exec tar -C "$CROOT" -cf - tmp ;;
            c1:/tmp/*) exec tar -C "$CROOT/tmp" -cf - "${2#c1:/tmp/}" ;;
        esac
        case $FAKE in
            bad) printf 'tar\000%s\000' "$MARKER" ;;
            missing) echo 'Error response from daemon: Could not find the file /usr/sbin/anacron in container c1' >&2; exit 1 ;;
            broken) echo 'daemon error' >&2; exit 1 ;;
        esac ;;
esac
DOCKER
chmod +x "$t/bin/docker"
MARKER=$marker; CROOT=$t/none; export MARKER CROOT
# These look at the machine running the tests too, so only check our own line.
container() { # name, FAKE value, wanted text
    out=$(FAKE=$2 $sh_cmd "$script" 2>&1)
    if printf '%s\n' "$out" | grep -qF -e "$3"; then echo "ok   $1"
    else echo "FAIL $1"; printf '%s\n' "$out"; fails=1; fi
}
container 'backdoored container' bad 'BACKDOOR FOUND in docker container c1'
container 'container without anacron' missing 'docker: checked 1 container(s)'
container 'container copy error is reported' broken 'could not check container c1'
container 'no docker permission is reported' noperm 'docker: could not list containers'

container 'container /tmp copy error is reported' tmpbroken 'could not check /tmp in container c1'
container 'container /tmp bad archive is reported' tmpgarbage 'could not read /tmp in container c1'
CROOT=$t/used
container 'triggered payload in a container' missing 'TRIGGERED PAYLOAD FILE: /tmp/anacron-abcDEF1 in docker container c1'
CROOT=$t/payload script=$t/patched.sh
container 'untriggered payload in a container' missing '  PAYLOAD FILE: /tmp/anacron-abcDEF1 in docker container c1'

[ "$fails" = 0 ] && echo 'all tests passed'
exit "$fails"
