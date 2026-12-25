# anacron-check

A shell script that checks Linux machines for the anacron backdoor, CVE-2026-159651. It checks one machine, or a list of machines over SSH.

The script does not run anacron or change the machines it checks.

## Quick start

The script is one file. Read it before you run it with `sudo`.

```sh
git clone https://github.com/ul0gic/anacron-check
cd anacron-check
sudo ./anacron-check.sh
```

Output on a Debian 13 machine without anacron:

```
  os: Debian GNU/Linux 13 (trixie)
  package: not installed, or not a dpkg system
  no anacron binary found
  history: no affected version in the dpkg logs, which start 2025-12-11
  docker: checked 0 container(s); images without a container are not checked
RESULT: NOT AFFECTED
```

## Check many machines

```sh
./anacron-check.sh web1 admin@10.0.0.5
./anacron-check.sh --sudo -f hosts.txt
```

Replace the host names with your own. `hosts.txt` has one host per line, and `#` starts a comment.

You need SSH key login, and each host key must already be in `known_hosts`. The script does not ask for passwords. `--sudo` needs passwordless sudo on the remote machine. Without root, the script may not be able to read some files in `/tmp`. It then reports the check as incomplete.

To check a mounted disk:

```sh
sudo ./anacron-check.sh --root /mnt/disk
```

## Results

Before you remove anacron, check what depends on it. Without it, daily, weekly and monthly jobs can stop on machines that are not always on.

| Exit code | Result | What to do |
|---|---|---|
| 0 | `NOT AFFECTED` | No action needed. See [Limits](#limits) for what this result does not rule out. |
| 0 | `NOT AFFECTED NOW` | An affected version was installed before. Read the `history` lines for the dates, and look for signs of an attack in that period. |
| 1 | `AFFECTED` | Install a fixed version. If there is none, run `sudo apt remove anacron`. |
| 2 | `SIGNS OF USE` | Assume that an attacker has root. Isolate the machine and keep the evidence. |
| 3 | `INCOMPLETE` | Read the output to find what the script could not check. |

For a list of machines, the script returns the most serious code: 2, then 1, then 3, then 0.

## CVE-2026-159651

| | |
|---|---|
| Type | Embedded malicious code (CWE-506) |
| Effect | A local user who has the one accepted payload can run it as root |
| CVSS 3.1 | 7.0, High (`AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H`) |
| Affected | Debian package versions 2.3-46 through 2.3-53, and Ubuntu 2.3-50ubuntu1 |
| Fixed | Debian 2.3-53.1 |
| Added | Commit dated 15 December 2025, released in 2.3-46 on 18 December 2025 |
| Disclosed | 24 December 2026 (UTC), by Google Security |

Status on 24 December 2026:

| Distribution | Version | Status |
|---|---|---|
| Debian 11, 12 and 13 | 2.3-30, 2.3-36, 2.3-43 | Not affected |
| Debian testing (forky) | 2.3-53.1 | Fixed |
| Debian unstable (sid) | 2.3-53.1 | Fixed |
| Ubuntu 26.04 LTS | 2.3-45ubuntu1 | Not affected |
| Ubuntu 26.10 and 27.04 development | 2.3-50ubuntu1 | Affected |
| Kali rolling | 2.3-53 | Affected |
| Raspbian testing | 2.3-53 | Affected |

Ubuntu 26.10 desktop installs anacron by default.

### How the backdoor works

The code arrived in a patch that lets anacron check the hash of a job script before it runs the script.

1. When anacron starts, it makes a file name of the form `/tmp/anacron-XXXXXXX`. The start time in seconds is the seed, so an attacker can calculate the name in advance.
2. If a file with that name exists and is 4096 bytes long, anacron decodes a SHA-256 hash. The hash is hidden in the text of an error message.
3. Another process must hold a lock on the file when anacron opens it, and then release it.
4. If the hash of the file matches, anacron runs the contents of the file as root. It also hides this job from its log messages.

The attacker must already be able to create files in `/tmp`. Only one payload is accepted, the file with this SHA-256 hash:

```
d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d
```

On 24 December 2026, the contents of that payload were not publicly known.

## What the script checks

- The anacron binary. The script searches it for the encoded hash. A version number can mislead, because a distribution can fix the package under its own version number.
- Files that match `/tmp/anacron-*`. The script looks for the payload, and for the `Message-ID` line that the backdoor adds to the file after the hash matches.
- The dpkg logs. The script reports when an affected version was installed, and when it was replaced or removed. This part uses version numbers.
- Docker and Podman containers on the machine, running or stopped. The script checks the anacron binary and the `/tmp/anacron-*` files in each one. It does not unpack files to disk.

## Limits

- `NOT AFFECTED` describes the machine at the time of the check. An attacker can delete the files in `/tmp`.
- The history goes back only as far as the dpkg logs. Old logs are deleted, and an attacker with root can edit them. The script does not read the logs inside containers.
- The script cannot see a container's `/tmp` if it is a `tmpfs` mount.
- The script does not check container images that have no container.
- An attacker with root can change what the script sees. If you suspect a machine, mount its disk on a clean one and use `--root`.
- The script finds this backdoor only.

## Requirements

A POSIX shell, `awk`, `grep`, `gzip`, `sed` and `sha256sum`. To check containers, you also need `tar`. To check other machines, you also need `ssh`.

## Tests

```sh
tests/test-anacron-check.sh
```

The tests use harmless files and stand-ins for `ssh` and `docker`. They pass in dash and bash, and with only BusyBox tools. The script also gave the correct result on these published packages: Debian 2.3-43, 2.3-53 (amd64 and arm64) and 2.3-53.1, and Ubuntu 2.3-50ubuntu1 (amd64).

## Sources

- [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-159651)
- [Disclosure by Charlie Schaezlein, Google Security](https://www.openwall.com/lists/oss-security/2026/12/24/12)
- [Changes to the payload file, by Shmulik Cohen, Apiiro](https://www.openwall.com/lists/oss-security/2026/12/24/24)
- [Commit that added the backdoor](https://salsa.debian.org/debian/anacron/-/commit/2ae4c0027845700e4ac8a9031c1804a0b318c8eb)
- [Commit that removed it](https://salsa.debian.org/debian/anacron/-/commit/1a02eb9a1b1adfa23c789dfcfadab5324d498ad7)
- [Debian bug 1120956, the request for the hash check](https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=1120956)

## License

[MIT](LICENSE)
