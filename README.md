# erc7579-exec-check

Offline ERC-7579 execution mode and packed/batch calldata decoder and bounds checker.

[![Checks](https://github.com/bde-labs/erc7579-exec-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/erc7579-exec-check/actions/workflows/checks.yml) ![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.11+, zero dependencies):

```sh
# Run without installing on an ERC-7579 JSONL file
uvx --from git+https://github.com/bde-labs/erc7579-exec-check erc7579-exec-check executions.jsonl

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/erc7579-exec-check
erc7579-exec-check executions.jsonl

# Or clone the repository and run on the bundled synthetic samples
git clone https://github.com/bde-labs/erc7579-exec-check.git && cd erc7579-exec-check
python3 -B -m erc7579_exec_check samples/clean.jsonl
```

Example output from `samples/clean.jsonl` (exits 0):

```text
single_default: decoded: callType=single (0x00) execType=default (0x00) modeSelector=0x00000000 modePayload=0x00000000000000000000000000000000000000000000 target=0x1111111111111111111111111111111111111111 value=0 calldata_bytes=4
delegate_exact: decoded: callType=delegatecall (0xff) execType=default (0x00) modeSelector=0x00000000 modePayload=0x00000000000000000000000000000000000000000000 target=0x2222222222222222222222222222222222222222 calldata_bytes=0
batch_try_canon: v5.7.0-array-checks: accept
batch_try_canon: decoded: callType=batch (0x01) execType=try (0x01) modeSelector=0x00000000 modePayload=0x00000000000000000000000000000000000000000000 items=1
batch_empty: v5.7.0-array-checks: accept
batch_empty: decoded: callType=batch (0x01) execType=default (0x00) modeSelector=0x00000000 modePayload=0x00000000000000000000000000000000000000000000 items=0
reserved_warn: reserved-bytes-set: reserved bytes 2..5 are 0x00000001; expected 0x00000000
reserved_warn: decoded: callType=single (0x00) execType=default (0x00) modeSelector=0x00000000 modePayload=0x00000000000000000000000000000000000000000000 target=0x3333333333333333333333333333333333333333 value=0 calldata_bytes=0
static_info: static-encoding-unspecified: ERC-7579 defines no calldata encoding for staticcall (0xfe); calldata not decoded
```

## Overview

This offline tool checks ERC-7579 mode and calldata encoding only. It is not a security audit. It says nothing about whether an account or a call is safe or worth making. The included addresses and calldata are made up.

Run `python3 -B -m erc7579_exec_check samples/clean.jsonl` or run `bash check` for the tests. Python 3.11 or newer is required; no dependencies or network access are needed.

Each JSONL line is an object with exactly three fields: `name`, `mode`, and `executionCalldata`. The name uses ASCII letters, digits, dots, underscores or hyphens, and is at most 128 characters. Both byte fields use `0x` followed by pairs of ASCII hex digits. Mode is exactly 32 bytes. Empty input is accepted.

Each finding is printed as `<name>: <rule>: <message>`. Errors, warnings and informational findings can appear together. Exit code 0 means no errors; 1 means at least one error; 2 means an argument, file read or UTF-8 decoding error.

The mode identifies the call and execution types, reserved bytes, selector and payload. Single and delegate calls use packed target and calldata fields; single calls also include a 32-byte value. Staticcall has no specified calldata encoding here. Batch checks examine the array and each item for bounds errors. The `v5.7.0-array-checks` result `accept` means only that OpenZeppelin `v5.7.0` `decodeBatch` returned without reverting at decode time; it does not mean later dereferencing is safe.

## Sources

- [ERC-7579 draft](https://eips.ethereum.org/EIPS/eip-7579)
- [OpenZeppelin draft ERC-7579 utilities, v5.7.0](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/v5.7.0/contracts/account/utils/draft-ERC7579Utils.sol)
- [OpenZeppelin PR 6771](https://github.com/OpenZeppelin/openzeppelin-contracts/pull/6771) and [commit ff0dc6b](https://github.com/OpenZeppelin/openzeppelin-contracts/commit/ff0dc6b)
- [ModeLib](https://github.com/erc7579/erc7579-implementation/blob/main/src/lib/ModeLib.sol) and [ExecutionLib](https://github.com/erc7579/erc7579-implementation/blob/main/src/lib/ExecutionLib.sol)

## Contributing

Bug reports and feature requests are welcome in [Issues](https://github.com/bde-labs/erc7579-exec-check/issues). Questions and general discussion belong in [Discussions](https://github.com/bde-labs/erc7579-exec-check/discussions).
