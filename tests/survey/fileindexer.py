"""Run from the repo root, keeping the Mach trace on stderr.

python3 tests/survey/fileindexer.py ./ipswrun --device iPhone15,2 --offline 24B156 2>trace

The lookup guest activates FileIndexer. Only post once both registrations
are in notifyd's queue. Require a delivery and a matching cancellation for
each token before proceeding. A successful notify_post alone proves neither.
"""
import subprocess
import sys


def observe(proc):
    def expect(*parts, suffix=""):
        for line in proc.stdout:
            sys.stderr.write(line)
            if all(part in line for part in parts) and line.rstrip().endswith(suffix):
                return line.rstrip()
        raise SystemExit(f"Missing trace event {parts} {suffix}")

    def step(n):
        proc.stdin.write(str(n))
        proc.stdin.flush()

    names = ("com.apple.mobile.keybagd.first_unlock", "com.apple.purplebuddy.setupdone")
    tokens = {}
    while len(tokens) < len(names):
        line = expect("[fileindexerd]", "mach_msg id 1026 to port", "bytes queued")
        for name in names:
            if name.encode().hex() + "00" in line:
                # The registration ends with the little-endian token.
                tokens[name] = line[-8:]

    for i, name in enumerate(names, 1):
        token = int.from_bytes(bytes.fromhex(tokens[name]), "little")
        step(i)
        if i == 1:
            print(expect("survey: setup needed before posts "))
        expect("[fileindexer]", "mach_msg id 1010 to port", name.encode().hex() + "00")
        expect("[notifyd]", "mach_msg id 1010 received")
        expect("[notifyd]", f"mach_msg id {token} to port", "24 bytes queued")
        expect("[fileindexerd]", f"mach_msg id {token} received", "24 bytes")
        expect("[fileindexerd]", "mach_msg id 1016 to port", "36 bytes queued", suffix=tokens[name])
        expect("[notifyd]", "mach_msg id 1016 received", "36 bytes")
        print(f"{name} token {token} delivered and cancelled")
    step(3)
    print(expect("survey: setup needed after posts "))
    for line in proc.stdout:
        sys.stderr.write(line)
    return proc.wait()


def main(exe, *args):
    command = [
        exe, "--root", "--on-demand", "com.apple.system.notification_center",
        "--on-demand", "com.apple.FileIndexer", "--trace-kind", "launchd,mach,proc",
        "--daemon", "survey.lookup=tests/survey/lookup.c --guest-only com.apple.FileIndexer",
        "--timeout", "45", *args, "tests/survey/fileindexer.c", "--guest-only",
    ]
    with subprocess.Popen(command, text=True, errors="replace", stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        return observe(proc)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
