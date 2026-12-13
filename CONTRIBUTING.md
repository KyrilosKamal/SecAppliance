# Contributing

Thanks for helping to improve SecAppliance.

## Set up

```bash
git clone https://github.com/KyrilosKamal/SecAppliance.git
cd SecAppliance
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q
```

Python 3.11 or newer is required. CI runs the suite on Linux 3.11/3.13
and Windows/macOS 3.13, plus a quality job (ruff, mypy, pip-audit,
coverage gate).

## Ground rules

1. **Tests first.** Write a test that fails for the right reason, then fix. Do
   not delete or weaken an existing test to make a change pass.
2. **No live network in tests.** Use fakes and loopback servers on port 0 (always
   closed in `finally`). Certificates and keys must be generated inside the
   pytest working directory, never in the repository.
3. **Mutation-check important tests.** Break the code on purpose in a scratch copy
   and confirm the test fails. A test that cannot fail proves nothing.
4. **Never report a skipped check as clean.** When a check cannot run, say so
   (a `not_testable` state and a scan limitation), do not return "no findings".
5. **Validate arguments before touching the filesystem**, and keep credentials
   out of the database, report and log.
6. **Keep changes small and documented.** Add an entry to `CHANGELOG.md` and, for
   non-trivial fixes, a note in `docs/REVIEW_FIXES.md` (problem, fix, how it was
   verified).

## Checks before a pull request

```bash
python -m ruff check main.py core utils tests
python -m mypy                                  # gradual scope in pyproject.toml
python -m py_compile main.py core/*.py utils/*.py tests/*.py
python -m pytest -q --cov                       # coverage floor 89%
python docs/smoke_test.py                       # real loopback end-to-end check
```

## Releases

One tag per version, created on the `release:` commit after CI is green:

```bash
git tag -a vX.Y.Z <release-commit> -m "SecAppliance X.Y.Z"
git push origin vX.Y.Z
```

Use "Create a merge commit" when merging, so the release commits stay in history.
