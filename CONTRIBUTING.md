# Contributing to `xdf2a2l`

Contributions, bug reports, and XDF dialect edge cases are welcome.

## Ground Rules (Licensing & Proprietary Files)

- **Do not submit proprietary OEM firmware images, factory A2L files, or
  unlicensed third-party code.** When reporting a dialect bug or edge case,
  reduce it to a minimal synthetic `.xdf` snippet (like those in `tests/` or
  `examples/synthetic/`).
- `xdf2a2l` is MIT-licensed and developed independently by **GKBitworks**. Keep the
  core converter dependency-free (Python standard library only) and never vendor
  or import copyleft dependencies such as `pyA2L` into the package itself.
- Preserve the project's **no-fabrication** principle: if an XDF construct
  cannot be represented accurately in ASAM MCD-2 MC, report it explicitly rather
  than silently approximating it.

## Development Setup

```sh
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

Optional external ASAP2 schema validation (runs the `pyA2L` test when
installed):

```sh
pip install ".[validate]"
pytest
```

## Verifying the Synthetic Demo

Before opening a pull request, confirm the synthetic demonstration still passes
cleanly:

```sh
xdf2a2l convert examples/synthetic/demo_ecu.xdf \
    --bin examples/synthetic/demo_ecu.bin \
    -o /tmp/demo_ecu.a2l \
    --report /tmp/demo_ecu.report.txt

xdf2a2l verify examples/synthetic/demo_ecu.xdf /tmp/demo_ecu.a2l \
    --bin examples/synthetic/demo_ecu.bin
```

## Reporting Bugs

Please include:
1. Your Python version and `xdf2a2l --version` output.
2. The exact command you ran and its exit code.
3. A minimal synthetic `.xdf` excerpt that reproduces the issue (and the
   relevant section of `--report` or `verify` output).
