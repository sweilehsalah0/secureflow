# Contributing

Thanks for considering a contribution.

## Before you start

- Open an issue to discuss substantial changes.
- Never commit credentials, private keys, personal data, or proprietary source code.
- Keep changes focused and explain the security rationale.

## Local setup

```bash
python -m venv .venv
# Activate the environment, then:
python -m pip install -e ".[dev]"
```

## Quality checks

```bash
pytest
ruff check .
```

Add or update tests for every rule or behavior change. Avoid rules that rely on executing scanned code. Document known false-positive and false-negative cases.

## Pull requests

Describe the change, its motivation, test results, and any limitations. Keep pull requests small and use clear commit messages.
