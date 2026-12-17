"""Synthetic --report contract for either implementation.

Run python3 -I tests/test_report.py or add --java-jar java/build/tattletale.jar
to run the same assertions against a freshly built Java version.
"""
import contextlib
import ctypes
import importlib.util
import io
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
with mock.patch.object(ctypes, 'CDLL', side_effect=OSError('fixture native loader disabled')):
    spec = importlib.util.spec_from_file_location('report_fixture', ROOT / 'python/tattletale.py')
    tt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tt)

JAR = None
FIRST = '2000-01-01T10:30:00Z'
LAST = '2000-01-08T12:00:00Z'
OPEN = 'EXPOSED open now (last recorded state)'


class ReportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / 'report fixture.db'

    def report(self):
        if JAR is None:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                tt.report(str(self.db))
            return out.getvalue()
        config = self.db.with_suffix('.env')
        config.write_text('')
        java = Path(os.environ['JAVA_HOME']) / 'bin' / 'java'
        return subprocess.run(
            [java, '--enable-native-access=ALL-UNNAMED', '-jar', JAR, '--report',
             '--config', config, '--db', self.db],
            cwd=self.db.parent, env={'HOME': str(self.db.parent), 'PATH': '/usr/bin:/bin'},
            check=True, timeout=20, stdout=subprocess.PIPE, text=True).stdout

    def check_rows(self, rows, lines):
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            conn.executescript(tt.SCHEMA)
            conn.executemany('INSERT INTO listeners(key, exposed, present, first_seen, last_seen)'
                             ' VALUES (?, ?, ?, ?, ?)', rows)
            conn.commit()
        expected = ['programs seen: 0', f'listeners seen: {len(rows)}', OPEN, *lines,
                    'startup items tracked: 0', 'process sightings kept: 0',
                    'credential events kept: 0', 'log events kept: 0']
        self.assertEqual(self.report(), '\n'.join(expected) + '\n')

    def test_open_first_even_when_history_sorts_first(self):
        self.check_rows([('a-past', 1, 0, FIRST, LAST), ('b-private', 0, 1, FIRST, LAST),
                         ('z-open', 1, 1, FIRST, LAST), ('c-open', 1, 1, FIRST, LAST)], [
            f'  c-open  (first seen {FIRST})',
            f'  z-open  (first seen {FIRST})',
            'EXPOSED history (last seen 2000-01-08)',
            f'  a-past  (last seen {LAST}, first seen {FIRST})'])

    def test_no_open_and_legacy_missing_dates(self):
        self.check_rows([('legacy', 1, None, None, None), ('past', 1, 0, FIRST, LAST)], [
            '  (none)',
            'EXPOSED history (last seen 2000-01-08)',
            f'  past  (last seen {LAST}, first seen {FIRST})',
            'EXPOSED history (last seen unknown)',
            '  legacy  (last seen unknown, first seen unknown)'])

    def test_no_exposed(self):
        self.check_rows([('private', 0, 1, FIRST, LAST)], ['  (none)'])

    def test_open_only(self):
        self.check_rows([('open', 1, 1, FIRST, LAST)], [f'  open  (first seen {FIRST})'])

    def test_missing_database(self):
        self.assertEqual(self.report(), 'no database yet\n')
        self.assertFalse(self.db.exists())


if __name__ == '__main__':
    if sys.argv[1:2] == ['--java-jar']:
        JAR = Path(sys.argv[2]).resolve(strict=True)
        del sys.argv[1:3]
    unittest.main()
