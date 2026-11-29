# Copyright 2026 Gian Paolo Franceschini. See LICENSE.
"""[Codex] Local Italian payment-destination comparison, advisory only.
No bank lookup, identity proof, payment authority or persistence.
"""
import json
import re
import sys
import unittest

MAX_INPUT = 512
IT_PATTERN = re.compile(r'IT[0-9]{2}[A-Z][0-9]{10}[A-Z0-9]{12}', re.ASCII)


def normalized(value):
    # Only ASCII spaces are presentation separators; reject other whitespace,
    # invisible characters, punctuation and Unicode lookalikes before folding.
    if type(value) is not str or not 1 <= len(value) <= 64:
        return None
    if re.fullmatch(r'[A-Za-z0-9 ]+', value, re.ASCII) is None:
        return None
    return value.replace(' ', '').upper()


def status(value):
    if value is None:
        return 'invalid-format'
    if not value.startswith('IT'):
        return 'unsupported-country' if re.match(r'^[A-Z]{2}', value) else 'invalid-format'
    if not IT_PATTERN.fullmatch(value) or not 2 <= int(value[2:4]) <= 98:
        return 'invalid-format'
    remainder = 0
    for char in value[4:] + value[:4]:
        if '0' <= char <= '9':
            remainder = (remainder * 10 + int(char)) % 97
        else:
            remainder = (remainder * 100 + ord(char) - 55) % 97
    return 'checksum-consistent' if remainder == 1 else 'checksum-mismatch'


def compare(invoice, reference):
    a, b = normalized(invoice), normalized(reference)
    sa, sb = status(a), status(b) if reference is not None else 'missing-reference'
    comparison = 'not-comparable'
    if sa == sb == 'checksum-consistent':
        comparison = 'same-entered-destination' if a == b else 'different-entered-destination'
    return dict(schema='aegis-payment-destination-v1', invoice_status=sa,
                reference_status=sb, comparison=comparison,
                independent_verification_required=True, payment_authorized=False)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def inspect(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_INPUT:
        return None
    try:
        entry = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
        if type(entry) is not dict or set(entry) != {'invoice', 'reference'}:
            return None
        if type(entry['invoice']) is not str or (entry['reference'] is not None and type(entry['reference']) is not str):
            return None
        return compare(entry['invoice'], entry['reference'])
    except (ValueError, TypeError, RecursionError):
        return None


def main(args):
    if args == ['--self-test']:
        return 0 if unittest.main(argv=[__file__], exit=False).result.wasSuccessful() else 1
    if args != ['--compare-stdin']:
        return 2
    try:
        result = inspect(sys.stdin.buffer.read(MAX_INPUT + 1))
    except OSError:
        result = None
    if result is None:
        print('{"schema":"aegis-payment-destination-v1","status":"invalid-input","payment_authorized":false}')
        return 2
    print(json.dumps(result, separators=(',', ':')))
    # Exit zero denotes a report, never a safe payment.
    return 0


class Tests(unittest.TestCase):
    @staticmethod
    def fixture(suffix='0'):
        # Deliberately fictional zero bank/branch fields; no bank interaction.
        bban = 'A' + '0' * 10 + '0' * 11 + suffix
        digits = ''.join(str(ord(c) - 55) if c.isalpha() else c for c in bban + 'IT00')
        return 'IT' + str(98 - int(digits) % 97).zfill(2) + bban

    def test_same_formatted(self):
        a = self.fixture()
        r = compare(' '.join(a[i:i+4] for i in range(0, len(a), 4)).lower(), a)
        self.assertEqual(r['comparison'], 'same-entered-destination')
        self.assertTrue(r['independent_verification_required'])
        self.assertFalse(r['payment_authorized'])
        self.assertNotIn(a, str(r))

    def test_changed_valid_checksum(self):
        self.assertEqual(compare(self.fixture(), self.fixture('1'))['comparison'], 'different-entered-destination')

    def test_missing_or_invalid_reference(self):
        for ref in (None, '', 'invalid', 'FR123', self.fixture()[:-1]):
            r = compare(self.fixture(), ref)
            self.assertEqual(r['comparison'], 'not-comparable')
            self.assertFalse(r['payment_authorized'])

    def test_checksum(self):
        a = self.fixture()
        self.assertEqual(status(a[:-1] + '1'), 'checksum-mismatch')
        self.assertEqual(status('IT00' + a[4:]), 'invalid-format')
        self.assertEqual(status('IT99' + a[4:]), 'invalid-format')

    def test_unicode_and_punctuation(self):
        a = self.fixture()
        for value in (a.replace('I', 'Ｉ'), a[:4] + '\u200b' + a[4:], a[:4] + '\t' + a[4:], a + '-', ' ' * 65, 1):
            self.assertEqual(compare(value, a)['invoice_status'], 'invalid-format')

    def test_country_and_structure(self):
        a = self.fixture()
        self.assertEqual(compare('FR' + a[2:], a)['invoice_status'], 'unsupported-country')
        self.assertEqual(compare(a[:4] + '1' + a[5:], a)['invoice_status'], 'invalid-format')
        self.assertEqual(compare(a[:5] + 'A' + a[6:], a)['invoice_status'], 'invalid-format')

    def test_input_protocol(self):
        for raw in (b'', b'x' * 513, b'[]', b'\xff', b'{"invoice":"a","invoice":"b","reference":null}', b'{"invoice":true,"reference":null}', b'{"invoice":"a","reference":null,"extra":1}'):
            self.assertIsNone(inspect(raw))

    def test_process(self):
        import subprocess
        from pathlib import Path
        command = [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--compare-stdin']
        a = self.fixture()
        for raw, code in ((json.dumps({'invoice':a,'reference':a}).encode(), 0), (b'{"invoice":"FAKE-CANARY"}', 2)):
            p = subprocess.run(command, input=raw, capture_output=True, timeout=5)
            self.assertEqual(p.returncode, code)
            self.assertFalse(json.loads(p.stdout)['payment_authorized'])
            self.assertNotIn(a.encode(), p.stdout + p.stderr)
            self.assertNotIn(b'FAKE-CANARY', p.stdout + p.stderr)
            self.assertEqual(p.stderr, b'')


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
