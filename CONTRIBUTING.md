# Contributing

Open an issue to discuss larger changes, or submit a focused pull request with
tests and a description of the behavior changed. Follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
Report vulnerabilities privately using [SECURITY.md](SECURITY.md).

## Development

Install Python 3.12+ and uv, then run:

```bash
uv sync --locked --extra dev
uv run pre-commit install
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy src/
uv build
```

Use synthetic credentials in tests and examples. Do not commit real tokens,
credential stores, or unredacted command output. Keep changes portable across
Linux, Windows, WSL, and macOS.

When upgrading dependencies, update `pyproject.toml` security floors as needed,
regenerate `uv.lock`, and run the checks above. CI tests Python 3.12 on Linux,
Windows, and macOS, plus Python 3.14 on Linux. A maintainer reviews and merges
pull requests after CI passes.
