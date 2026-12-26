"""Compare a native mapping with a guest mapping across a host write.

From the repo root:
    python3 tests/kernel/memory/maphost.py ./ipswrun 27.3.1
    python3 tests/kernel/memory/maphost.py ./ipswrun --device iPhone15,2 27.2.1
"""
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def probe(binary, runner, mode):
    with tempfile.TemporaryDirectory() as home:
        root = Path(home)
        data = root / "data"
        data.write_bytes(b"ab")
        command = [binary, home]
        if runner:
            exe, *args = runner
            command = [exe, "--mount", f"/probe={home}", *args, binary, "/probe"]
        command.append(mode)
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as proc:
            try:
                deadline = time.monotonic() + 60
                while not (root / "ready").exists():
                    if proc.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError(f"mapping never ready: {command}")
                    time.sleep(0.01)
                # Let the guest finish close(ready) and enter its wait loop.
                time.sleep(0.05)
                with data.open("r+b", buffering=0) as out:
                    if mode == "grow":
                        out.seek(80 * 1024 * 1024 - 1)
                        out.write(b"T")
                        out.seek(0)
                    out.write(b"H")
                (root / "done").touch()
                output, _ = proc.communicate(timeout=30)
                if proc.returncode:
                    raise subprocess.CalledProcessError(proc.returncode, command)
                with data.open("rb") as saved:
                    head = saved.read(2)
                    saved.seek(-1, 2)
                    return output, head, saved.read(1), data.stat().st_size
            finally:
                if proc.poll() is None:
                    proc.kill()


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("usage: maphost.py IPSWRUN [FLAGS] VERSION")
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "maphost"
        subprocess.run(["clang", "-arch", "arm64", "-o", binary,
                        Path(__file__).with_suffix(".c")], check=True)
        for mode in ("calls", "spin", "mach", "grow"):
            native = probe(binary, [], mode)
            print(mode, "native", native, flush=True)
            guest = probe(Path(__file__).with_suffix(".c"), sys.argv[1:], mode)
            print(mode, "guest", guest, flush=True)
            if guest != native:
                sys.exit(1)
