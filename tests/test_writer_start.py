"""Writer entry and settings checks, isolated in a temporary data directory.

python3 -I tests/test_writer_start.py
python3 -I tests/test_writer_start.py --java-jar java/build/tattletale.jar

No watcher loop. A directory or a non-database file keeps the writer from
opening a usable database. The lock holder is a disposable test process.
"""
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
JAR = None
LOCK = 'tattletale.lock'
HOLDER = """
import fcntl, os, sys
with open(sys.argv[1], 'a+b') as f:
    fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    f.truncate(0)
    f.write(('%d\\n' % os.getpid()).encode())
    f.flush()
    print('held', flush=True)
    sys.stdin.buffer.read(1)
    os._exit(0)
"""


class StartupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = {'HOME': tmp.name, 'PATH': '/usr/bin:/bin'}
        self.config = self.root / 'empty.env'
        self.config.write_text('')
        self.db = self.root / 'directory.db'
        self.db.mkdir()
        self.lock = self.root / LOCK
        if JAR:
            java = Path(os.environ['JAVA_HOME']) / 'bin' / 'java'
            self.command = [java, '--enable-native-access=ALL-UNNAMED', '-jar', JAR]
        else:
            self.command = [sys.executable, '-I', '-B', ROOT / 'python/tattletale.py']

    def cli(self, *args):
        return subprocess.run(self.command + ['--config', self.config, *args],
                              cwd=self.root, env=self.env, timeout=15,
                              capture_output=True, text=True)

    def hold(self):
        p = subprocess.Popen([sys.executable, '-I', '-B', '-c', HOLDER, self.lock],
                             cwd=self.root, env=self.env, text=True,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(p.__exit__, None, None, None)
        self.assertEqual(p.stdout.readline(), 'held\n')
        return p

    def test_busy_names_holder_before_database_open(self):
        p = self.hold()
        result = self.cli('--db', self.db)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f'watcher lock held by pid {p.pid}', result.stderr)
        self.assertEqual(self.lock.read_text(), f'{p.pid}\n')
        self.assertFalse((self.root / 'tattletale.pid').exists())

    def test_abrupt_exit_releases_lock_without_unlink(self):
        p = self.hold()
        inode = self.lock.stat().st_ino
        p.kill()
        p.wait(timeout=5)
        old = self.lock.read_text()
        result = self.cli('--db', self.db)
        self.assertEqual(result.returncode, 1)
        replacement = self.lock.read_text()
        self.assertRegex(replacement, r'^[1-9][0-9]{0,18}\n\Z')
        self.assertNotEqual(replacement, old)
        self.assertEqual(self.lock.stat().st_ino, inode)
        with self.lock.open('r+b') as f:
            fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Both reached the deliberate SQLite refusal. Java reports its child exiting.
        expected = ('tattletale: database connection unusable; watcher stopped' if JAR else
                    f'tattletale: cannot open database {self.db}: unable to open database file')
        self.assertIn(expected, result.stderr.splitlines())

    def test_refuse_lock_link_without_writing_its_target(self):
        target = self.root / 'unrelated'
        target.write_text('untouched')
        self.lock.symlink_to(target)
        result = self.cli('--db', self.db)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cannot lock data directory', result.stderr)
        self.assertEqual(target.read_text(), 'untouched')

    def test_report_ignores_lock_and_creates_nothing(self):
        p = self.hold()
        missing = self.root / 'missing.db'
        result = self.cli('--db', missing, '--report')
        self.assertEqual((result.returncode, result.stdout), (0, 'no database yet\n'))
        self.assertFalse(missing.exists())
        self.assertEqual(self.lock.read_text(), f'{p.pid}\n')

    def test_refuse_wrong_case_setting(self):
        self.config.write_text('TATTLETALE_notify=false\n')
        result = self.cli('--show-settings')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unknown setting(s): TATTLETALE_notify', result.stderr)
        self.assertFalse(self.lock.exists())

    def test_refuse_empty_database(self):
        for source in ('file', 'environment', 'flag'):
            with self.subTest(source=source):
                self.config.write_text('TATTLETALE_DB=\n' if source == 'file' else '')
                self.env.pop('TATTLETALE_DB', None)
                if source == 'environment':
                    self.env['TATTLETALE_DB'] = ''
                args = ['--db', ''] if source == 'flag' else []
                result = self.cli('--show-settings', *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('db: expected a non-empty path', result.stderr)
                self.assertNotIn('Traceback', result.stderr)
                self.assertFalse(self.lock.exists())

    def test_effective_flag_wins_and_valid_case_works(self):
        self.config.write_text('TATTLETALE_DB=\nTATTLETALE_NOTIFY=false\n')
        result = self.cli('--db', self.db, '--show-settings')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(str(self.db), result.stdout)
        self.assertRegex(result.stdout, r'notify\s+= False')
        self.assertFalse(self.lock.exists())

    def assert_lock_refusal(self, db, protected):
        before = protected.read_bytes()
        result = self.cli('--db', db)
        self.assertEqual(protected.read_bytes(), before)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('tattletale: cannot lock data directory', result.stderr.splitlines())

    def test_refuse_hard_link_without_changing_either_name(self):
        other = self.root / 'other'
        # Valid pid text so the content check cannot mask a missing link check.
        other.write_bytes(b'12345\n')
        os.link(other, self.lock)
        self.assert_lock_refusal(self.db, other)
        self.assertTrue(self.lock.samefile(other))

    def test_refuse_foreign_lock_content(self):
        self.lock.write_bytes(b'not a pid\n')
        self.assert_lock_refusal(self.db, self.lock)

    def test_refuse_twenty_digit_lock_content(self):
        self.lock.write_bytes(b'1' * 20)
        self.assert_lock_refusal(self.db, self.lock)

    def test_refuse_database_at_lock_path(self):
        # Valid as a stale lock, invalid as SQLite even on the old writer.
        self.lock.write_bytes(b'1234567890123456789\n')
        self.assert_lock_refusal(self.lock, self.lock)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--java-jar']:
        JAR = Path(sys.argv[2]).resolve(strict=True)
        del sys.argv[1:3]
    unittest.main()
