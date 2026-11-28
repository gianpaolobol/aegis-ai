# Copyright 2026 Gian Paolo Franceschini. See LICENSE.
"""[Codex] Local, manually supplied URL batch advisory; no fetch or navigation."""
import json
import sys
import unittest
import subprocess
from pathlib import Path
from url_advisory import assess, MAX_CHARS

MAX_BYTES = 32768
MAX_ITEMS = 64


def evaluate(raw):
    result = dict(schema='aegis-url-batch-v1', status='invalid-input',
                  selected_indicators_require_review=True, navigation_authorized=False,
                  reputation_verified=False, items=[])
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_BYTES:
        return result
    try:
        values = json.loads(raw.decode('utf-8'))
    except (ValueError, RecursionError, OverflowError):
        return result
    if (type(values) is not list or not 1 <= len(values) <= MAX_ITEMS or
            any(type(v) is not str or not 1 <= len(v) <= MAX_CHARS for v in values)):
        return result
    items = []
    for index, value in enumerate(values, 1):
        advisory = assess(value)
        items.append(dict(index=index, priority=advisory['priority'], reasons=advisory['reasons']))
    return dict(result, status='advisory-only', items=items,
                selected_indicators_require_review=any(x['priority'] != 'no-selected-indicators' for x in items))


def main(args):
    if args == ['--self-test']:
        return 0 if unittest.main(argv=[__file__], exit=False).result.wasSuccessful() else 1
    if args != ['--audit-stdin']:
        print('Usage: url_batch.py --audit-stdin (JSON array via stdin) or --self-test', file=sys.stderr)
        return 2
    try:
        report = evaluate(sys.stdin.buffer.read(MAX_BYTES + 1))
    except OSError:
        print('Input unavailable.', file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=True, separators=(',', ':')))
    return 0 if report['status'] == 'advisory-only' else 2


class Fixtures(unittest.TestCase):
    def test_order_and_mixed_review(self):
        r = evaluate(b'["https://example.invalid/FAKE-CANARY","http://example.invalid"]')
        self.assertEqual(r['status'], 'advisory-only')
        self.assertTrue(r['selected_indicators_require_review'])
        self.assertEqual([x['index'] for x in r['items']], [1, 2])
        self.assertEqual(r['items'][1]['reasons'], ['unencrypted-scheme'])
        self.assertNotIn('FAKE-CANARY', str(r))
        self.assertNotIn('example.invalid', str(r))

    def test_no_indicators_never_authorize(self):
        r = evaluate(b'["https://example.invalid"]')
        self.assertFalse(r['selected_indicators_require_review'])
        self.assertFalse(r['navigation_authorized'])
        self.assertFalse(r['reputation_verified'])

    def test_invalid_batch_has_no_partial_result(self):
        for raw in (b'[]', b'{}', b'null', b'\xff', b'[NaN]', b'["https://example.invalid",1]',
                    b'["FAKE-CANARY",""]', b'[' * 1500 + b']' * 1500, b'x' * (MAX_BYTES + 1)):
            r = evaluate(raw)
            self.assertEqual(r['status'], 'invalid-input')
            self.assertEqual(r['items'], [])
            self.assertTrue(r['selected_indicators_require_review'])
            self.assertFalse(r['navigation_authorized'])
            self.assertNotIn('FAKE-CANARY', str(r))

    def test_limits(self):
        for n in (1, MAX_ITEMS):
            self.assertEqual(len(evaluate(json.dumps(['https://example.invalid'] * n).encode())['items']), n)
        for values in (['https://example.invalid'] * (MAX_ITEMS + 1), ['x' * (MAX_CHARS + 1)]):
            self.assertEqual(evaluate(json.dumps(values).encode())['status'], 'invalid-input')

    def test_ambiguous_string_stays_advisory(self):
        r = evaluate(b'["https://example.invalid\\n"]')
        self.assertTrue(r['selected_indicators_require_review'])
        self.assertEqual(r['items'][0]['reasons'], ['ambiguous-characters'])

    def test_process_contract(self):
        cmd = [sys.executable, '-E', '-s', str(Path(__file__).resolve())]
        for raw, code in ((b'["https://FAKE-CANARY@example.invalid"]', 0),
                          (b'{"FAKE-CANARY":1}', 2)):
            p = subprocess.run(cmd + ['--audit-stdin'], input=raw, capture_output=True, timeout=5)
            self.assertEqual(p.returncode, code)
            self.assertEqual(p.stderr, b'')
            self.assertNotIn(b'FAKE-CANARY', p.stdout)
            self.assertFalse(json.loads(p.stdout)['navigation_authorized'])
        p = subprocess.run(cmd + ['FAKE-CANARY'], capture_output=True, timeout=5)
        self.assertEqual(p.returncode, 2)
        self.assertNotIn(b'FAKE-CANARY', p.stdout + p.stderr)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
