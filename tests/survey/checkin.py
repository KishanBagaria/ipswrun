"""Compare bootstrap_check_in in this Mac's login session and a macOS restore image.

From the repo root run python3 tests/survey/checkin.py ./ipswrun --offline 27.2.1.
Pass --device before the release to compare a particular hardware model.
"""
from pathlib import Path
import difflib
import os
import plistlib
import re
import subprocess
import sys
import tempfile
from xml.parsers.expat import ExpatError


def collect(root):
    names = set()
    for kind, domain, filename in [
        ("Daemons", "system", "disabled.plist"),
        ("Agents", f"gui/{os.getuid()}", "disabled.501.plist"),
    ]:
        labels = set()
        for path in Path("/System/Library/Launch" + kind).glob("*.plist"):
            try:
                job = plistlib.loads(path.read_bytes())
            except (plistlib.InvalidFileException, ExpatError):
                # Some shipped files have nonstandard XML declarations.
                job = plistlib.loads(subprocess.check_output(
                    ["plutil", "-convert", "binary1", "-o", "-", path]))
            names.update(job.get("MachServices", {}))
            labels.add(job.get("Label"))
        # Apply the same overrides in the guest. A disabled job's name is free.
        output = subprocess.check_output(["launchctl", "print-disabled", domain], text=True)
        entries = re.findall(r'"([^"]+)"\s*=>\s*(enabled|disabled)', output)
        flags = {label: value == "disabled" for label, value in entries if label in labels}
        (root / "overrides" / filename).write_bytes(plistlib.dumps(flags))
    if not names:
        raise RuntimeError("no Mach services found")
    (root / "names").write_text("".join(name + "\n" for name in sorted(names)))
    return len(names)


def main(exe, *args):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "overrides").mkdir()
        count = collect(root)
        probe = root / "checkin"
        subprocess.run(["clang", "-arch", "arm64", "-o", probe,
                        Path(__file__).with_suffix(".c")], check=True)
        native = subprocess.check_output([probe, root / "names"], text=True).splitlines(True)
        guest = subprocess.check_output([
            exe, "--mount", f"/survey={root}",
            "--mount", f"/private/var/db/com.apple.xpc.launchd={root}/overrides",
            *args, probe, "/survey/names",
        ], text=True).splitlines(True)
        print(f"{count} names, two check-ins per name")
        if native != guest or len(native) != count:
            sys.stdout.writelines(difflib.unified_diff(native, guest, "native", "guest"))
            return 1
        return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
