# Contributing

Thanks for contributing to `aap-verify`.

## Development setup

1. Install Python 3.10+.
2. Install project in editable mode:

```bash
pip install -e .[dev]
```

## Local checks

Run before opening a pull request:

```bash
python -m black --check .
python -m ruff check .
python -m unittest discover -s tests -p "test_*.py"
```

## Pull requests

- Keep changes focused and scoped.
- Add or update tests for behavior changes.
- Document user-facing changes in `CHANGELOG.md`.
- Include rationale for validation/security behavior changes.

## Commit style

Use concise imperative subjects, for example:

- `feat: add strict archive file reconciliation`
- `fix(cli): add --version output`
- `docs: expand verification model`
