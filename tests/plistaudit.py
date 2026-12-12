#!/usr/bin/env python3
"""plistaudit.py [dir...]: the keys the launchd plists of a system have (of a job, of a Mach
service, of a socket, of a KeepAlive), how many jobs have each, and whether the emulator's
sources name the key anywhere. A key they do not name is one the emulator cannot be acting on:
each is a way a job may behave here as it does not on the device. The directories default to
this Mac's own (/System/Library/LaunchDaemons, LaunchAgents and LaunchAngels)."""
import collections, glob, os, plistlib, re, sys

here = os.path.dirname(os.path.abspath(__file__))
dirs = sys.argv[1:] or ["/System/Library/LaunchDaemons", "/System/Library/LaunchAgents", "/System/Library/LaunchAngels"]
source = ""
for f in glob.glob(os.path.join(here, "..", "emulator", "*.go")):
    if not f.endswith("_test.go"):
        source += open(f, encoding="utf-8").read()
named = set(re.findall(r'"([A-Za-z_][A-Za-z0-9_.]*)"', source)) | set(re.findall(r'plist:"([^"]+)"', source))
lower = {n.lower() for n in named}

counts = {kind: collections.Counter() for kind in ("job", "MachServices", "Sockets", "KeepAlive", "LaunchEvents")}
example = {}
jobs = 0
for d in dirs:
    for f in sorted(glob.glob(os.path.join(d, "*.plist"))):
        try:
            p = plistlib.load(open(f, "rb"))
        except Exception:
            continue
        jobs += 1
        def seen(kind, key):
            counts[kind][key] += 1
            example.setdefault((kind, key), os.path.basename(f))
        for key, v in p.items():
            seen("job", key)
            if key in ("MachServices", "Sockets") and isinstance(v, dict):
                for options in v.values():
                    if isinstance(options, dict):
                        for option in options:
                            seen(key, option)
            if key == "KeepAlive" and isinstance(v, dict):
                for option in v:
                    seen(key, option)
            if key == "LaunchEvents" and isinstance(v, dict):
                for stream in v:
                    seen(key, stream)

print(f"{jobs} jobs in {', '.join(dirs)}")
for kind, c in counts.items():
    print(f"\n{kind} keys the emulator's sources do not name:")
    missing = [(n, k) for k, n in c.items() if k not in named and k.lower() not in lower]
    for n, k in sorted(missing, reverse=True):
        print(f"  {n:5d}  {k}   (e.g. {example[(kind, k)]})")
    print(f"  ({len(c) - len(missing)} of {len(c)} are named)")
