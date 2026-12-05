# Contributing

Thanks for helping. Issues and pull requests are welcome in English or Hebrew.

**Security issues:** do not open a public issue. See [SECURITY.md](SECURITY.md).

## Set up

```bash
git clone https://github.com/yossi338/pq-secure-channel.git
cd pq-secure-channel
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

Interop tests also need Rust (`cargo`) and JDK 25; without them they are skipped locally and run in CI.

## Rules for cryptographic code

1. **No new primitives.** Use OpenSSL through `cryptography` (Python) or the JDK (Java). New
   constructions need a published standard or a clear reference, and a design note in `docs/`.
2. **Test vectors first.** Any change to a wire format or key schedule comes with official vectors
   (`tests/kat/`) or a cross-check against an independent implementation (Rust `ohttp`, Java client).
3. **Fail closed, uniform errors.** No error message may reveal why decryption or verification failed.
4. **Wire-format changes** update `docs/PROTOCOL_PQC2.md`, `CHANGELOG.md`, and both Python and Java.
5. **Small, reviewable pull requests.** One concern per PR, with tests.

## Pull requests

- CI must be green (tests on Python 3.10–3.13, minimum `cryptography`, Rust and Java interop, demo).
- Add a line to `CHANGELOG.md` under "Unreleased".
- Keep the history readable: one logical change per commit, no force-pushes to `main`.
- Documentation is bilingual. If you change `README.md` or `docs/`, update the Hebrew copy in
  `README.he.md` / `docs/he/` too, or say in the PR that you could not.

## Licence of contributions

By submitting a contribution you agree that it is licensed under the
[Apache License 2.0](LICENSE) (section 5 of the licence), and that you have the right to submit it.
