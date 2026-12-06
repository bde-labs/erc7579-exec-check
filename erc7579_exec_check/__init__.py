from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Callable, Literal, TextIO


@dataclass(frozen=True)
class Finding:
    name: str
    rule: str
    severity: Literal['error', 'warning', 'info']
    message: str


def format_finding(finding: Finding) -> str:
    return f'{finding.name}: {finding.rule}: {finding.message}'


def exit_code_for(findings: list[Finding]) -> int:
    return int(any(f.severity == 'error' for f in findings))


NAME = re.compile(r'\A[A-Za-z0-9._-]{1,128}\Z', re.ASCII)
HEX = re.compile(r'\A0x(?:[0-9a-fA-F]{2})*\Z', re.ASCII)
MAX64 = (1 << 64) - 1


def _constant(value: str) -> None:
    raise ValueError(f'invalid constant {value}')


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate key {json.dumps(key)}')
        result[key] = value
    return result


def _batch(data: bytes, add: Callable[[str, str, str], None]) -> int | None:
    n = len(data)
    def word(offset: int) -> int:
        return int.from_bytes(data[offset:offset + 32], 'big')
    error = None
    if n < 32:
        error = ('short-batch', f'batch calldata has length {n} (need at least 32 bytes)')
    else:
        offset = word(0)
        if offset > n - 32:
            error = ('array-offset-out-of-bounds', f'array offset {offset} leaves no room for 32-byte length word in {n}-byte buffer')
        else:
            length = word(offset)
            remaining = n - offset - 32
            if length > MAX64:
                error = ('array-length-too-large', f'array length {length} exceeds uint64 max')
            elif remaining < length * 32:
                error = ('array-pointers-out-of-bounds', f'buffer has {remaining} bytes after length word; need {length * 32} for {length} item pointers')
    if error:
        add(error[0], 'error', error[1])
        add('v5.7.0-array-checks', 'info', 'reject')
        return None
    base = offset + 32
    for i in range(length):
        item_offset = word(base + i * 32)
        if item_offset > MAX64:
            add('item-offset-too-large', 'error', f'item {i}: offset {item_offset} exceeds uint64 max')
            continue
        ptr = base + item_offset
        if ptr + 96 > n:
            add('item-head-out-of-bounds', 'error', f'item {i}: 0x60-byte head at {ptr} exceeds {n}-byte buffer')
            continue
        cd_offset = word(ptr + 64)
        if cd_offset > MAX64:
            add('calldata-offset-too-large', 'error', f'item {i}: callData offset {cd_offset} exceeds uint64 max')
            continue
        len_ptr = ptr + cd_offset
        cd_ptr = len_ptr + 32
        if cd_ptr > n:
            add('calldata-length-out-of-bounds', 'error', f'item {i}: callData length word at {len_ptr} exceeds {n}-byte buffer')
            continue
        cd_len = word(len_ptr)
        if cd_len > n - cd_ptr:
            add('calldata-out-of-bounds', 'error', f'item {i}: callData length {cd_len} at {cd_ptr} exceeds {n}-byte buffer')
    add('v5.7.0-array-checks', 'info', 'accept')
    return length


def check_jsonl_text(text: str) -> list[Finding]:
    findings: list[Finding] = []
    if not text:
        return findings
    lines = text.split('\n')
    if lines[-1] == '':
        lines.pop()
    for lineno, raw in enumerate(lines, 1):
        if raw.endswith('\r'):
            raw = raw[:-1]
        try:
            obj = json.loads(raw, parse_constant=_constant, object_pairs_hook=_pairs)
        except (ValueError, RecursionError) as exc:
            msg = str(exc).replace('\r', ' ').replace('\n', ' ')
            findings.append(Finding(f'line-{lineno}', 'invalid-json', 'error', f'line {lineno}: {msg}'))
            continue
        if not isinstance(obj, dict):
            findings.append(Finding(f'line-{lineno}', 'invalid-json', 'error', f'line {lineno}: expected JSON object'))
            continue
        name = obj.get('name')
        valid_name = isinstance(name, str) and NAME.fullmatch(name) is not None
        display = name if valid_name else f'line-{lineno}'
        entry: list[Finding] = []
        def add(rule: str, severity: str, message: str) -> None:
            entry.append(Finding(display, rule, severity, message))
        if 'name' not in obj:
            add('missing-field', 'error', f"line {lineno}: missing required field 'name'")
        elif not valid_name:
            add('invalid-field', 'error', f"line {lineno}: field 'name' must be a string matching [A-Za-z0-9._-]{{1,128}}")
        decoded: dict[str, bytes | None] = {}
        for key in ('mode', 'executionCalldata'):
            value = obj.get(key)
            decoded[key] = None
            if key not in obj:
                add('missing-field', 'error', f"line {lineno}: missing required field '{key}'")
            elif not isinstance(value, str):
                add('invalid-field', 'error', f"line {lineno}: field '{key}' must be a string")
            elif not HEX.fullmatch(value):
                add('invalid-hex', 'error', f"line {lineno}: field '{key}' must be 0x followed by even ASCII hex digits")
            else:
                data = bytes.fromhex(value[2:])
                if key == 'mode' and len(data) != 32:
                    add('invalid-mode-length', 'error', f'line {lineno}: mode has length {len(data)} (expected 32 bytes)')
                else:
                    decoded[key] = data
        for key in sorted(obj.keys() - {'name', 'mode', 'executionCalldata'}):
            add('unexpected-field', 'error', f'line {lineno}: unexpected field {json.dumps(key)}')
        mode, cd = decoded['mode'], decoded['executionCalldata']
        if mode is not None:
            call, ex = mode[0], mode[1]
            calls = {0: 'single', 1: 'batch', 254: 'staticcall', 255: 'delegatecall'}
            execs = {0: 'default', 1: 'try'}
            if call not in calls:
                add('unknown-calltype', 'error', f'unknown callType 0x{call:02x}')
            if ex not in execs:
                add('unknown-exectype', 'error', f'unknown execType 0x{ex:02x}')
            if mode[2:6] != bytes(4):
                add('reserved-bytes-set', 'warning', f'reserved bytes 2..5 are 0x{mode[2:6].hex()}; expected 0x00000000')
            if cd is not None and call in calls:
                suffix = None
                if call == 254:
                    add('static-encoding-unspecified', 'info', 'ERC-7579 defines no calldata encoding for staticcall (0xfe); calldata not decoded')
                elif call == 1:
                    count = _batch(cd, add)
                    if count is not None:
                        suffix = f'items={count}'
                else:
                    minimum = 52 if call == 0 else 20
                    if len(cd) < minimum:
                        label = 'single' if call == 0 else 'delegate'
                        add(f'short-{label}', 'error', f'{calls[call]} calldata has length {len(cd)} (need at least {minimum} bytes)')
                    else:
                        suffix = f'target=0x{cd[:20].hex()} '
                        if call == 0:
                            suffix += f'value={int.from_bytes(cd[20:52], "big")} '
                        suffix += f'calldata_bytes={len(cd) - minimum}'
                if suffix is not None and not any(f.severity == 'error' for f in entry):
                    add('decoded', 'info', f'callType={calls[call]} (0x{call:02x}) execType={execs[ex]} (0x{ex:02x}) modeSelector=0x{mode[6:10].hex()} modePayload=0x{mode[10:].hex()} {suffix}')
        findings.extend(entry)
    return findings


class _Parser(argparse.ArgumentParser):
    def __init__(self, stdout: TextIO, stderr: TextIO):
        super().__init__(allow_abbrev=False)
        self.stdout, self.stderr = stdout, stderr

    def _print_message(self, message: str | None, file: TextIO | None = None) -> None:
        if message:
            (self.stderr if file is sys.stderr else self.stdout).write(message)


def main(argv: list[str] | None = None, stdout: TextIO | None = None, stderr: TextIO | None = None, read_bytes: Callable[[Path], bytes] | None = None) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    parser = _Parser(stdout, stderr)
    parser.add_argument('path')
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code)
    try:
        data = (read_bytes or Path.read_bytes)(Path(args.path)).decode('utf-8', errors='strict')
    except (OSError, UnicodeDecodeError) as exc:
        stderr.write(f'error: {str(exc).replace(chr(10), " ").replace(chr(13), " ")}\n')
        return 2
    findings = check_jsonl_text(data)
    for finding in findings:
        stdout.write(format_finding(finding) + '\n')
    return exit_code_for(findings)
