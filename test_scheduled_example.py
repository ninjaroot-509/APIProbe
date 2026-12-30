import fcntl
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class ScheduledExampleTest(unittest.TestCase):
    def test_exit_codes_bounded_history_and_redaction(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            collection = root / 'collection.json'
            history = root / 'history'
            for content, expected in [
                ('{"requests":[{"url":"http://127.0.0.1/secret-marker"}]}', 0),
                ('{"requests":[{"url":"http://example.com/secret-marker"}]}', 1),
                ('secret-marker', 2),
            ]:
                collection.write_text(content)
                run = subprocess.run([sys.executable, '-B', 'examples/scheduled_validate.py', str(collection), str(history)],
                                     capture_output=True, text=True)
                self.assertEqual(run.returncode, expected)
                self.assertNotIn('secret-marker', run.stdout + run.stderr)
                records = [json.loads(path.read_text()) for path in history.glob('run-*.json')]
                self.assertEqual(max(records, key=lambda record: record['time_ns'])['exit_code'], expected)
            collection.write_text('{"requests":[{"url":"http://127.0.0.1/"}]}')
            for _ in range(11):
                run = subprocess.run([sys.executable, '-B', 'examples/scheduled_validate.py', str(collection), str(history)],
                                     capture_output=True, text=True)
                self.assertEqual(run.returncode, 0)
            files = list(history.glob('run-*.json'))
            self.assertEqual(len(files), 10)
            for path in files:
                self.assertEqual(set(json.loads(path.read_text())), {'time_ns', 'exit_code'})
                self.assertNotIn('secret-marker', path.read_text())
            with (history / '.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                run = subprocess.run([sys.executable, '-B', 'examples/scheduled_validate.py', str(collection), str(history)],
                                     capture_output=True, text=True)
                self.assertEqual(run.returncode, 75)
                self.assertIn('Skipped', run.stderr)


if __name__ == '__main__':
    unittest.main()
