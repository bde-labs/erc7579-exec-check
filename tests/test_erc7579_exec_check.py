import io
import json
from pathlib import Path
import subprocess
import sys
import unittest

from erc7579_exec_check import check_jsonl_text, exit_code_for, main


def word(n):
    return n.to_bytes(32, 'big')


def mode(call=0, ex=0):
    return bytes([call, ex]) + bytes(30)


def row(m=mode(), cd=bytes(52), **extra):
    return json.dumps(dict(name='test', mode='0x' + m.hex(), executionCalldata='0x' + cd.hex(), **extra))


def canonical():
    return word(32) + word(1) + word(32) + bytes(12) + bytes.fromhex('11' * 20) + word(0) + word(96) + word(4) + bytes.fromhex('deadbeef') + bytes(28)


def batch(pointer=32, head=None):
    return word(32) + word(1) + word(pointer) + (head or b'')


class Tests(unittest.TestCase):
    def rules(self, text):
        return [f.rule for f in check_jsonl_text(text)]

    def check(self, m, cd, expected):
        findings = check_jsonl_text(row(m, cd))
        self.assertEqual([f.rule for f in findings], expected)
        self.assertEqual(exit_code_for(findings), 1 if any(f.severity == 'error' for f in findings) else 0)
        return findings

    def test_mode_single_default_all_zeros(self):
        f = self.check(mode(), bytes(56), ['decoded'])
        self.assertIn('single (0x00) execType=default', f[0].message)
        self.assertEqual(exit_code_for(f), 0)

    def test_mode_batch_try_canonical_256(self):
        f = self.check(mode(1, 1), canonical(), ['v5.7.0-array-checks', 'decoded'])
        self.assertIn('accept', f[0].message)
        self.assertIn('execType=try', f[1].message)
        self.assertEqual(exit_code_for(f), 0)

    def test_mode_reserved_bytes_set_warning_and_boundaries(self):
        for i in (2, 5):
            m = bytearray(mode()); m[i] = 1
            f = self.check(m, bytes(52), ['reserved-bytes-set', 'decoded'])
            self.assertEqual(f[0].severity, 'warning')
            self.assertEqual(exit_code_for(f), 0)
        m = bytearray(mode()); m[6] = m[10] = 1
        f = self.check(m, bytes(52), ['decoded'])
        self.assertIn('modeSelector=0x01000000 modePayload=0x01', f[0].message)
        self.assertEqual(exit_code_for(f), 0)

    def test_mode_unknown_calltype_skips_calldata(self):
        self.assertEqual(exit_code_for(self.check(mode(2), b'', ['unknown-calltype'])), 1)

    def test_mode_unknown_exectype_still_checks_calldata(self):
        self.assertEqual(exit_code_for(self.check(mode(0, 2), bytes(51), ['unknown-exectype', 'short-single'])), 1)
        self.assertEqual(exit_code_for(self.check(mode(0, 2), bytes(52), ['unknown-exectype'])), 1)

    def test_packed_single_exact_52_and_short_51(self):
        f = self.check(mode(), bytes(52), ['decoded'])
        self.assertIn('calldata_bytes=0', f[0].message)
        self.assertEqual(exit_code_for(f), 0)
        self.assertEqual(exit_code_for(self.check(mode(), bytes(51), ['short-single'])), 1)

    def test_packed_delegate_exact_20_and_short_19(self):
        f = self.check(mode(255), bytes(20), ['decoded'])
        self.assertIn('calldata_bytes=0', f[0].message)
        self.assertEqual(exit_code_for(f), 0)
        self.assertEqual(exit_code_for(self.check(mode(255), bytes(19), ['short-delegate'])), 1)

    def test_staticcall_info_not_decoded(self):
        for cd in (b'', b'abc'):
            f = self.check(mode(254), cd, ['static-encoding-unspecified'])
            self.assertEqual(f[0].severity, 'info')
            self.assertEqual(exit_code_for(f), 0)

    def test_batch_empty_canonical_64_and_zero_32(self):
        for cd in (word(32) + word(0), bytes(32)):
            f = self.check(mode(1), cd, ['v5.7.0-array-checks', 'decoded'])
            self.assertEqual(f[0].message, 'accept')
            self.assertIn('items=0', f[1].message)
            self.assertEqual(exit_code_for(f), 0)

    def test_batch_array_short_and_offset_oob(self):
        for cd, rule in ((bytes(31), 'short-batch'), (word(33) + bytes(32), 'array-offset-out-of-bounds')):
            f = self.check(mode(1), cd, [rule, 'v5.7.0-array-checks'])
            self.assertEqual(f[-1].message, 'reject')

    def test_batch_array_length_too_large_and_pointers_oob(self):
        for cd, rule in ((word(32) + word(1 << 64), 'array-length-too-large'), (word(32) + word(2) + word(0), 'array-pointers-out-of-bounds'), (word(1) + bytes(64), 'array-pointers-out-of-bounds')):
            f = self.check(mode(1), cd, [rule, 'v5.7.0-array-checks'])
            self.assertEqual(f[-1].message, 'reject')

    def test_batch_pr_6771_item_offset_too_large_and_uint64_boundary(self):
        for n, rule in (((1 << 256) - 256, 'item-offset-too-large'), (1 << 64, 'item-offset-too-large'), ((1 << 64) - 1, 'item-head-out-of-bounds')):
            f = self.check(mode(1), batch(n), [rule, 'v5.7.0-array-checks'])
            self.assertIn('item 0:', f[0].message)
            self.assertEqual(f[-1].message, 'accept')

    def test_batch_item_head_oob_and_exact_fit(self):
        f = self.check(mode(1), batch(33, bytes(96)), ['item-head-out-of-bounds', 'v5.7.0-array-checks'])
        self.assertIn('item 0:', f[0].message)
        self.assertEqual(f[-1].message, 'accept')
        f = self.check(mode(1), batch(32, word(0) + word(0) + word(96) + word(0)), ['v5.7.0-array-checks', 'decoded'])
        self.assertEqual(f[0].message, 'accept')

    def test_batch_calldata_offset_too_large_and_length_word_oob(self):
        for offset, rule in ((1 << 64, 'calldata-offset-too-large'), (65, 'calldata-length-out-of-bounds')):
            f = self.check(mode(1), batch(32, word(0) + word(0) + word(offset)), [rule, 'v5.7.0-array-checks'])
            self.assertIn('item 0:', f[0].message)
            self.assertEqual(f[-1].message, 'accept')

    def test_batch_calldata_out_of_bounds_canonical_0x40_and_uint64_cd_len(self):
        for n in (64, 1 << 64):
            cd = canonical()[:192] + word(n) + canonical()[224:]
            f = self.check(mode(1), cd, ['calldata-out-of-bounds', 'v5.7.0-array-checks'])
            self.assertIn('item 0:', f[0].message)
            self.assertEqual(f[-1].message, 'accept')

    def test_batch_multi_item_continues_and_names_each_index(self):
        cd = word(32) + word(2) + word(1 << 64) + word(64) + word(0) + word(0) + word(96) + word(1)
        f = self.check(mode(1), cd, ['item-offset-too-large', 'calldata-out-of-bounds', 'v5.7.0-array-checks'])
        self.assertIn('item 0', f[0].message); self.assertIn('item 1', f[1].message)
        self.assertEqual(f[-1].message, 'accept')

    def test_hygiene_json_errors_constants_duplicates_nesting_blank_empty(self):
        self.assertEqual(check_jsonl_text(''), [])
        self.assertEqual(exit_code_for(check_jsonl_text('')), 0)
        blank = check_jsonl_text('\n')
        self.assertEqual([f.rule for f in blank], ['invalid-json'])
        self.assertEqual(blank[0].name, 'line-1')
        self.assertTrue(blank[0].message.startswith('line 1:'))
        text = '\n'.join(['{', '[1]', 'NaN', '{"name":"a","name":"b"}', '[' * 2000 + ']' * 2000, row()])
        findings = check_jsonl_text(text)
        self.assertEqual([f.rule for f in findings], ['invalid-json'] * 5 + ['decoded'])
        for lineno, finding in enumerate(findings[:5], 1):
            self.assertEqual(finding.name, f'line-{lineno}')
            self.assertTrue(finding.message.startswith(f'line {lineno}:'))
            self.assertNotIn('\n', finding.message)
            self.assertNotIn('\r', finding.message)
        self.assertEqual(exit_code_for(findings), 1)

    def test_hygiene_missing_each_required_field(self):
        for key in ('name', 'mode', 'executionCalldata'):
            obj = json.loads(row()); del obj[key]
            f = check_jsonl_text(json.dumps(obj))
            self.assertEqual(f[0].rule, 'missing-field')
            self.assertEqual(f[0].message, f"line 1: missing required field '{key}'")
            if key == 'name': self.assertEqual(f[0].name, 'line-1')
        obj = {'mode': 'bad', 'executionCalldata': '0x0'}
        f = check_jsonl_text(json.dumps(obj))
        self.assertEqual([x.rule for x in f], ['missing-field', 'invalid-hex', 'invalid-hex'])
        self.assertTrue(all(x.name == 'line-1' and x.message.startswith('line 1:') for x in f))
        obj = {'mode': '0x' + mode(2).hex(), 'executionCalldata': '0x0'}
        f = check_jsonl_text(json.dumps(obj))
        self.assertEqual([x.rule for x in f], ['missing-field', 'invalid-hex', 'unknown-calltype'])
        self.assertTrue(all(x.name == 'line-1' for x in f))

    def test_hygiene_invalid_field_types_name_allowlist_and_trailing_newline(self):
        for key, value in (('name', 1), ('name', 'a b'), ('name', 'x' * 129), ('name', 'ok\n'), ('name', 'u\u2028x'), ('mode', 1), ('executionCalldata', 1)):
            obj = json.loads(row()); obj[key] = value
            f = check_jsonl_text(json.dumps(obj, ensure_ascii=False))
            self.assertIn('invalid-field', [x.rule for x in f])
            invalid = next(x for x in f if x.rule == 'invalid-field')
            self.assertEqual(invalid.name, 'line-1' if key == 'name' else 'test')
            self.assertTrue(invalid.message.startswith('line 1:'))
            self.assertTrue(all('\n' not in x.message for x in f))

    def test_hygiene_unexpected_field_sorted_and_escaped(self):
        f = check_jsonl_text(row(**{'z': 1, 'a\nb': 2}))
        self.assertEqual([x.rule for x in f], ['unexpected-field', 'unexpected-field'])
        self.assertIn('"a\\nb"', f[0].message)

    def test_hygiene_hex_allowlist_and_mode_length(self):
        for value in ('00', '0X00', '0x0', '0x00 ', '0x_0', '0xéé', '0x' + '00' * 32 + '\n'):
            obj = json.loads(row()); obj['mode'] = value
            self.assertIn('invalid-hex', self.rules(json.dumps(obj)))
        for n in (31, 33): self.check(bytes(n), b'', ['invalid-mode-length'])
        obj = json.loads(row(mode(2))); obj['executionCalldata'] = '0x00\n'
        self.assertEqual(self.rules(json.dumps(obj)), ['invalid-hex', 'unknown-calltype'])
        obj['mode'] = 'bad'
        self.assertEqual(self.rules(json.dumps(obj)), ['invalid-hex', 'invalid-hex'])

    def test_cli_exit_codes_args_unreadable_and_non_utf8_seam(self):
        for args, reader in (([], None), (['a', 'b'], None), (['--bad'], None), (['missing'], lambda p: (_ for _ in ()).throw(FileNotFoundError('missing'))), (['samples'], None), (['x'], lambda p: b'\xff\xfe')):
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(main(args, out, err, reader), 2)
            self.assertEqual(out.getvalue(), ''); self.assertTrue(err.getvalue())
        self.assertEqual(main(['-h'], io.StringIO(), io.StringIO()), 0)

    def test_cli_samples_match_expected_and_exit_codes(self):
        for name, code in (('clean', 0), ('batch_drift', 1), ('mode_and_packed_errors', 1), ('hygiene_errors', 1)):
            p = subprocess.run([sys.executable, '-B', '-m', 'erc7579_exec_check', f'samples/{name}.jsonl'], capture_output=True, text=True)
            self.assertEqual(p.returncode, code); self.assertEqual(p.stderr, '')
            self.assertEqual(p.stdout, Path(f'samples/{name}.expected').read_text())


if __name__ == '__main__':
    unittest.main()
