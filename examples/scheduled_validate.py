"""One offline validation run for an external scheduler (POSIX only)."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

KEEP = 10


def run(collection, directory):
    directory = Path(directory)
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (directory / '.lock').open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print('Skipped: another run is active', file=sys.stderr)
                return 75
            result = subprocess.run([sys.executable, '-m', 'apiprobe', '--validate', str(collection)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            code = result.returncode if result.returncode in (0, 1, 2) else 2
            # Replace the oldest slot; only a timestamp and exit code are stored.
            slots = [directory / f'run-{i:02}.json' for i in range(KEEP)]
            target = min(slots, key=lambda p: p.stat().st_mtime_ns if p.exists() else -1)
            with tempfile.NamedTemporaryFile(mode='w', dir=directory, delete=False, encoding='utf-8') as tmp:
                temporary = tmp.name
                json.dump({'time_ns': time.time_ns(), 'exit_code': code}, tmp)
            try:
                os.replace(temporary, target)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
            print(f'Validation finished: exit {code}')
            return code
    except OSError:
        print('Validation could not be recorded', file=sys.stderr)
        return 2


if __name__ == '__main__':
    if len(sys.argv) != 3:
        print('Usage: python examples/scheduled_validate.py COLLECTION HISTORY_DIR', file=sys.stderr)
        sys.exit(2)
    sys.exit(run(sys.argv[1], sys.argv[2]))
