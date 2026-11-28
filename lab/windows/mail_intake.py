# Copyright 2026 Gian Paolo Franceschini. See LICENSE.
"""[Codex] Bounded offline EML structure intake; no content execution or trust."""
import json
import sys
import unittest
from email import policy
from email.parser import BytesParser

MAX_BYTES = 262144
MAX_PARTS = 64
MAX_DEPTH = 8
MAX_HEADERS = 128


def inspect(raw):
    result = dict(schema='aegis-mail-intake-v1', status='invalid-input',
                  parts=0, attachment_parts=0, html_parts=0, nested_messages=0,
                  reported_auth_headers=False, authentication_verified=False,
                  content_executed=False, action_authorized=False, reasons=[])
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_BYTES:
        return result
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)
        todo = [(message, 0)]
        reasons = set()
        parts = attachments = html = nested = 0
        auth = False
        while todo:
            part, depth = todo.pop()
            parts += 1
            if parts > MAX_PARTS or depth > MAX_DEPTH:
                return result
            headers = list(part.raw_items())
            if len(headers) > MAX_HEADERS:
                return result
            names = [name.lower() for name, _ in headers]
            if any(n in names for n in ('authentication-results', 'received-spf', 'dkim-signature', 'arc-authentication-results')):
                auth = True
                reasons.add('unverified-authentication-headers')
            if any(names.count(n) > 1 for n in ('from', 'content-type', 'content-disposition', 'content-transfer-encoding', 'mime-version')):
                reasons.add('ambiguous-headers')
            for name in ('content-type', 'content-disposition', 'content-transfer-encoding', 'from'):
                for header in part.get_all(name, []):
                    if getattr(header, 'defects', ()):
                        reasons.add('malformed-message')
            if part.defects:
                reasons.add('malformed-message')
            kind = part.get_content_type()
            if kind == 'text/html':
                html += 1
                reasons.add('html-not-rendered')
            if part.get_content_disposition() == 'attachment' or part.get_filename() is not None:
                attachments += 1
                reasons.add('attachment-not-inspected')
            if kind.startswith('message/'):
                nested += 1
                reasons.add('nested-message')
            if part.is_multipart():
                children = part.get_payload()
                if type(children) is not list or len(children) + parts + len(todo) > MAX_PARTS:
                    return result
                todo.extend((child, depth + 1) for child in reversed(children))
            elif kind.startswith('multipart/'):
                reasons.add('malformed-message')
        if not message.get_all('from'):
            reasons.add('missing-author-header')
        return dict(result, status='advisory-only', parts=parts,
                    attachment_parts=attachments, html_parts=html, nested_messages=nested,
                    reported_auth_headers=auth, reasons=sorted(reasons))
    except Exception:
        # Parser errors never echo the source or imply a clean message.
        return result


def main(args):
    if args == ['--self-test']:
        return 0 if unittest.main(argv=[__file__], exit=False).result.wasSuccessful() else 1
    if args != ['--inspect-stdin']:
        print('Usage: mail_intake.py --inspect-stdin or --self-test', file=sys.stderr)
        return 2
    try:
        report = inspect(sys.stdin.buffer.read(MAX_BYTES + 1))
    except OSError:
        print('Input unavailable.', file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=True, separators=(',', ':')))
    return 0 if report['status'] == 'advisory-only' else 2


class Tests(unittest.TestCase):
    def test_plain(self):
        r = inspect(b'From: author@example.invalid\nSubject: FAKE-CANARY\n\nhello')
        self.assertEqual((r['status'], r['parts'], r['attachment_parts']), ('advisory-only', 1, 0))
        self.assertNotIn('FAKE-CANARY', str(r))
        self.assertNotIn('example.invalid', str(r))
        self.assertFalse(r['action_authorized'])
        self.assertFalse(r['authentication_verified'])

    def test_forged_authentication(self):
        r = inspect(b'From: a@example.invalid\nAuthentication-Results: fake; dmarc=pass\n\nbody')
        self.assertTrue(r['reported_auth_headers'])
        self.assertFalse(r['authentication_verified'])
        self.assertIn('unverified-authentication-headers', r['reasons'])

    def test_html_attachment(self):
        raw = (b'From: a@example.invalid\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n'
               b'--x\nContent-Type: text/html\n\n<script>FAKE-CANARY</script>\n'
               b'--x\nContent-Type: application/octet-stream; name=FAKE-CANARY.txt\n'
               b'Content-Disposition: attachment\nContent-Transfer-Encoding: base64\n\ninvalid!\n--x--\n')
        r = inspect(raw)
        self.assertEqual((r['parts'], r['html_parts'], r['attachment_parts']), (3, 1, 1))
        self.assertFalse(r['content_executed'])
        self.assertNotIn('FAKE-CANARY', str(r))
        self.assertIn('attachment-not-inspected', r['reasons'])

    def test_duplicates_and_malformed(self):
        r = inspect(b'From: a@example.invalid\nFrom: b@example.invalid\nContent-Type: multipart/mixed\n\nbody')
        self.assertIn('ambiguous-headers', r['reasons'])
        self.assertIn('malformed-message', r['reasons'])

    def test_nested(self):
        r = inspect(b'Content-Type: message/rfc822\n\nFrom: a@example.invalid\n\nbody')
        self.assertEqual(r['nested_messages'], 1)
        self.assertEqual(r['parts'], 2)
        self.assertIn('missing-author-header', r['reasons'])

    def test_limits(self):
        many = b'Content-Type: multipart/mixed; boundary=x\n\n' + (b'--x\n\nbody\n' * MAX_PARTS) + b'--x--\n'
        deep = (b'Content-Type: message/rfc822\n\n' * (MAX_DEPTH + 2)) + b'\nbody'
        headers = b'X-Header: a\n' * (MAX_HEADERS + 1) + b'\nbody'
        for raw in (None, b'', b'x' * (MAX_BYTES + 1), many, deep, headers):
            r = inspect(raw)
            self.assertEqual(r['status'], 'invalid-input')
            self.assertEqual(r['parts'], 0)
            self.assertFalse(r['action_authorized'])

    def test_process(self):
        import subprocess
        from pathlib import Path
        cmd = [sys.executable, '-I', str(Path(__file__).resolve()), '--inspect-stdin']
        for raw, code in ((b'From: a@example.invalid\n\nFAKE-CANARY', 0), (b'', 2)):
            p = subprocess.run(cmd, input=raw, capture_output=True, timeout=5)
            self.assertEqual(p.returncode, code)
            self.assertFalse(json.loads(p.stdout)['action_authorized'])
            self.assertNotIn(b'FAKE-CANARY', p.stdout + p.stderr)
            self.assertEqual(p.stderr, b'')


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
