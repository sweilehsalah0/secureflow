# SecureFlow

**A lightweight, local-first static security scanner for source code.**

SecureFlow searches source files for a small set of potentially risky coding patterns and produces readable terminal or JSON reports. It is an educational, extensible starting point for secure development workflows.

> **Important:** SecureFlow is a pattern-based aid, not a complete security audit. A match is not proof of a vulnerability, and no match does not prove that code is secure. Always review findings in context.

## Features

- Recursively scans supported source files without executing them.
- Detects credential-like literals, disabled TLS verification, dynamic execution, shell invocation patterns, SQL interpolation candidates, unsafe HTML insertion, and wildcard CORS settings.
- Emits human-readable or JSON output.
- Supports CI-friendly exit codes with `--fail-on`.
- Skips common dependency, build, and virtual-environment directories.
- Uses Python's standard library at runtime.

## Requirements

- Python 3.10 or newer.

## Install from source

```bash
git clone https://github.com/sweilehsalah0/secureflow.git
cd secureflow
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Usage

```bash
secureflow .
secureflow ./my-project
secureflow ./my-project --format json
secureflow ./my-project --fail-on medium
```

Or run without installing the console command:

```bash
python -m secureflow.cli .
```

## Rule catalogue

| Rule | Severity | What it flags |
|---|---|---|
| SF001 | High | Credential-like hardcoded string assignments |
| SF002 | High | Disabled TLS certificate verification |
| SF003 | High | Python `eval()` / `exec()` calls |
| SF004 | Medium | Python shell command invocation patterns |
| SF005 | Medium | Potential Python SQL string interpolation |
| SF006 | Medium | Direct HTML insertion patterns in JavaScript/TypeScript |
| SF007 | Low | Wildcard CORS configuration |

Rules are intentionally conservative and may produce false positives. See [Security Model](docs/SECURITY_MODEL.md).

## Development

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Roadmap

- [ ] Configurable rule profiles and ignore files
- [ ] SARIF output for code-scanning integrations
- [ ] Dependency and secret scanning integrations
- [ ] Baseline support to track newly introduced findings
- [ ] More language-aware analysis to reduce false positives

## Security

See [SECURITY.md](SECURITY.md) for responsible vulnerability reporting. Do not publish real secrets in issues or pull requests.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

MIT. See [LICENSE](LICENSE).
