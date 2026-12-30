import subprocess
import unittest
from unittest.mock import patch

from rule_checks import merge, validate
from sync_guard import git


class SyncTests(unittest.TestCase):
    def test_non_overlapping(self):
        self.assertEqual(merge(list('abc'), list('xbc'), list('aby')), list('xby'))

    def test_appends(self):
        self.assertEqual(merge(['a'], ['a', 's', 'x'], ['a', 'c', 'x']), ['a', 's', 'x', 'c'])

    def test_conflicting(self):
        for left, right in [('axc', 'ayc'), ('ac', 'axc'), ('a', 'abxc'), ('axbc', 'aybc')]:
            with self.subTest(left=left, right=right), self.assertRaises(ValueError):
                merge(list('abc'), list(left), list(right))

    def test_valid(self):
        for rule in ['DOMAIN-SUFFIX,t.co', 'PROCESS-NAME,中文游戏.EXE', 'IP-CIDR,1.2.3.4/32',
                     'IP-CIDR6,::1/128,no-resolve', 'AND,((NETWORK,UDP),(DST-PORT,10000-20000))']:
            validate(rule)

    def test_invalid(self):
        for rule in ['DOMAIN-SUFFIX,1.2.3.0/24', 'PROCESS-NAME,# note', 'DOMAIN-SUFFIX,cod.exe',
                     'PROCESS-NAME,AND,((PROTOCOL,UDP),(DEST-PORT,1-9))', 'DOMAIN,', 'DOMAIN,a..b',
                     'IP-CIDR,192.168.0.30/24', 'IP-ASN,0', 'AND,((NETWORK,UDP),(DST-PORT,20-1))']:
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                validate(rule)

    @patch('sync_guard.time.sleep')
    @patch('sync_guard.subprocess.run')
    def test_retry(self, run, sleep):
        error = subprocess.CompletedProcess([], 1, '', 'connection reset')
        run.side_effect = [error, error, subprocess.CompletedProcess([], 0, 'ok', '')]
        self.assertEqual(git('fetch'), 'ok')
        self.assertEqual(sleep.call_count, 2)

    @patch('sync_guard.subprocess.run')
    def test_no_auth_retry(self, run):
        run.return_value = subprocess.CompletedProcess([], 1, '', 'authentication failed')
        with self.assertRaises(RuntimeError):
            git('push')
        self.assertEqual(run.call_count, 1)


if __name__ == '__main__':
    unittest.main()
