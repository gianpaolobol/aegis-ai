# Copyright 2026 Gian Paolo Franceschini. See LICENSE.
"""[Codex] Time-bounded EML worker supervisor; not an OS security sandbox."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

MAX_BYTES = 262144
MAX_REPORT = 4096
TIMEOUT = 3
WORKER = Path(__file__).resolve().with_name('mail_intake.py')
COUNTS = ('parts', 'attachment_parts', 'html_parts', 'nested_messages')
FLAGS = ('reported_auth_headers', 'authentication_verified', 'content_executed', 'action_authorized')
REASONS = frozenset(('unverified-authentication-headers', 'ambiguous-headers',
                     'malformed-message', 'html-not-rendered', 'attachment-not-inspected',
                     'nested-message', 'missing-author-header'))
FIELDS = frozenset(('schema', 'status', 'reasons', *COUNTS, *FLAGS))


def failure(status):
    return dict(schema='aegis-mail-supervisor-v1', status=status,
                report=None, action_authorized=False)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def validate(output, code):
    if type(output) is not bytes or not 1 <= len(output) <= MAX_REPORT:
        return failure('invalid-worker-report')
    try:
        r = json.loads(output, object_pairs_hook=unique_object)
        if type(r) is not dict or r.keys() != FIELDS or r['schema'] != 'aegis-mail-intake-v1':
            raise ValueError('schema')
        if any(type(r[k]) is not int or not 0 <= r[k] <= 64 for k in COUNTS):
            raise ValueError('count')
        if any(r[k] > r['parts'] for k in COUNTS[1:]):
            raise ValueError('count relationship')
        if any(type(r[k]) is not bool for k in FLAGS) or any(r[k] for k in FLAGS[1:]):
            raise ValueError('authority')
        reasons = r['reasons']
        if type(reasons) is not list or len(reasons) > len(REASONS) or any(type(x) is not str or x not in REASONS for x in reasons):
            raise ValueError('reasons')
        if len(set(reasons)) != len(reasons):
            raise ValueError('duplicate reason')
        if r['reported_auth_headers'] != ('unverified-authentication-headers' in reasons):
            raise ValueError('auth consistency')
        if code == 2 and r['status'] == 'invalid-input' and not any(r[k] for k in (*COUNTS, *FLAGS)) and not reasons:
            return failure('worker-rejected-input')
        if code != 0 or r['status'] != 'advisory-only' or r['parts'] == 0:
            raise ValueError('status')
        for count, reason in zip(COUNTS[1:], ('attachment-not-inspected', 'html-not-rendered', 'nested-message')):
            if bool(r[count]) != (reason in reasons):
                raise ValueError('indicator consistency')
        return dict(schema='aegis-mail-supervisor-v1', status='advisory-only',
                    report=r, action_authorized=False)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return failure('invalid-worker-report')


def supervise(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_BYTES:
        return failure('invalid-input')
    # Fixed trusted worker, no shell, no inherited credentials or user Python path.
    # Process separation and timeout do not enforce OS network/memory privileges.
    env = {}
    if os.name == 'nt' and 'SystemRoot' in os.environ:
        env['SystemRoot'] = os.environ['SystemRoot']
    try:
        with tempfile.TemporaryDirectory(prefix='aegis-mail-') as cwd:
            p = subprocess.run([sys.executable, '-I', '-B', str(WORKER), '--inspect-stdin'],
                               input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=TIMEOUT, cwd=cwd, env=env, check=False)
    except subprocess.TimeoutExpired:
        return failure('worker-timeout')
    except OSError:
        return failure('worker-unavailable')
    return validate(p.stdout, p.returncode)


def main(args):
    if args == ['--self-test']:
        return 0 if unittest.main(argv=[__file__], exit=False).result.wasSuccessful() else 1
    if args != ['--inspect-stdin']:
        return 2
    try:
        report = supervise(sys.stdin.buffer.read(MAX_BYTES + 1))
    except OSError:
        report = failure('invalid-input')
    print(json.dumps(report, ensure_ascii=True, separators=(',', ':')))
    return 0 if report['status'] == 'advisory-only' else 2


class Tests(unittest.TestCase):
    def payload(self):
        return dict(schema='aegis-mail-intake-v1', status='advisory-only',
                    parts=1, attachment_parts=0, html_parts=0, nested_messages=0,
                    reported_auth_headers=False, authentication_verified=False,
                    content_executed=False, action_authorized=False, reasons=[])

    def test_valid(self):
        self.assertEqual(validate(json.dumps(self.payload()).encode(), 0)['status'], 'advisory-only')

    def test_authority_and_types(self):
        for key, value in (('action_authorized', True), ('authentication_verified', True),
                           ('content_executed', True), ('parts', True), ('attachment_parts', 2)):
            r = dict(self.payload(), **{key: value})
            self.assertEqual(validate(json.dumps(r).encode(), 0)['status'], 'invalid-worker-report')

    def test_no_untrusted_output(self):
        for r in (dict(self.payload(), extra='FAKE-CANARY'),
                  dict(self.payload(), reasons=['FAKE-CANARY']),
                  dict(self.payload(), attachment_parts=1),
                  dict(self.payload(), reported_auth_headers=True)):
            result = validate(json.dumps(r).encode(), 0)
            self.assertEqual(result['status'], 'invalid-worker-report')
            self.assertNotIn('FAKE-CANARY', str(result))

    def test_bad_protocol(self):
        for output in (b'', b'{' * MAX_REPORT, b'x' * (MAX_REPORT + 1),
                       b'{"schema":"a","schema":"b"}', b'[]', b'\xff'):
            self.assertEqual(validate(output, 0)['status'], 'invalid-worker-report')
        self.assertEqual(validate(json.dumps(self.payload()).encode(), -9)['status'], 'invalid-worker-report')

    def test_worker_rejection(self):
        r = dict(self.payload(), status='invalid-input', parts=0)
        self.assertEqual(validate(json.dumps(r).encode(), 2)['status'], 'worker-rejected-input')

    def test_no_launch_for_invalid(self):
        with patch('subprocess.run') as run:
            for raw in (None, b'', b'x' * (MAX_BYTES + 1)):
                self.assertEqual(supervise(raw)['status'], 'invalid-input')
            run.assert_not_called()

    def test_timeout_and_unavailable(self):
        for error, expected in ((subprocess.TimeoutExpired('fixture', TIMEOUT), 'worker-timeout'),
                                (OSError('FAKE-CANARY'), 'worker-unavailable')):
            with patch('subprocess.run', side_effect=error) as run:
                r = supervise(b'From: a@example.invalid\n\nhello')
                self.assertEqual(r['status'], expected)
                self.assertFalse(r['action_authorized'])
                self.assertNotIn('FAKE-CANARY', str(r))
                self.assertEqual(run.call_args.kwargs['timeout'], TIMEOUT)
                self.assertNotIn('PYTHONPATH', run.call_args.kwargs['env'])

    def test_real_worker(self):
        raw = b'From: a@example.invalid\nAuthentication-Results: fake; dmarc=pass\n\nFAKE-CANARY'
        r = supervise(raw)
        self.assertEqual(r['status'], 'advisory-only')
        self.assertTrue(r['report']['reported_auth_headers'])
        self.assertFalse(r['report']['authentication_verified'])
        self.assertNotIn('FAKE-CANARY', str(r))
        self.assertNotIn('example.invalid', str(r))


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
