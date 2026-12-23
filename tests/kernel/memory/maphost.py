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


def probe(binary, runner):
    with tempfile.TemporaryDirectory() as home:
        root = Path(home)
        data = root / "data"
        data.write_bytes(b"ab")
        command = [binary, home]
        if runner:
            exe, *args = runner
            command = [exe, "--mount", f"/probe={home}", *args, binary, "/probe"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as proc:
            try:
                deadline = time.monotonic() + 60
                while not (root / "ready").exists():
                    if proc.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError(f"mapping never ready: {command}")
                    time.sleep(0.01)
                with data.open("r+b") as out:
                    out.write(b"H")
                (root / "done").touch()
                output, _ = proc.communicate(timeout=30)
                if proc.returncode:
                    raise subprocess.CalledProcessError(proc.returncode, command)
                return output, data.read_bytes()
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
        native = probe(binary, [])
        print("native", native, flush=True)
        guest = probe(Path(__file__).with_suffix(".c"), sys.argv[1:])
        print("guest", guest)
        if guest != native:
            sys.exit(1)
