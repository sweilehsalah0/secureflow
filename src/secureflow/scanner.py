"""Rule-based static scanner for common security footguns.

This scanner reports suspicious source patterns; it does not prove exploitability.
It never executes scanned code and skips common generated/vendor directories.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    message: str
    file: str
    line: int
    recommendation: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    pattern: re.Pattern[str]
    message: str
    recommendation: str
    extensions: tuple[str, ...] = (".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".rb", ".go", ".java")


RULES: tuple[Rule, ...] = (
    Rule("SF001", "high", "Hardcoded credential candidate", re.compile(r"(?i)\b(api[_-]?key|secret|password|token)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]"), "A credential-like value appears to be hardcoded.", "Move secrets to a secret manager or environment variable, and rotate any real credential."),
    Rule("SF002", "high", "Disabled TLS certificate verification", re.compile(r"(?i)(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)"), "TLS certificate verification appears to be disabled.", "Enable certificate verification and configure trusted certificates correctly."),
    Rule("SF003", "high", "Dynamic code execution", re.compile(r"\b(eval|exec)\s*\("), "Dynamic code execution can turn untrusted input into executable code.", "Avoid eval/exec; use safe parsers and explicit allow-listed operations.", (".py",)),
    Rule("SF004", "medium", "Shell command construction", re.compile(r"(?i)(os\.system\s*\(|subprocess\.(?:Popen|run|call)\s*\([^\n]*(?:shell\s*=\s*True))"), "A shell command is being invoked; review whether untrusted input can reach it.", "Prefer argument arrays with shell=False and validate all externally supplied values.", (".py",)),
    Rule("SF005", "medium", "SQL string interpolation candidate", re.compile(r"(?i)(execute|executemany)\s*\(\s*(f['\"]|['\"][^'\"]*%s|['\"][^'\"]*\+\s*[a-z_])"), "SQL may be assembled through string interpolation or concatenation.", "Use parameterized queries and pass values separately.", (".py",)),
    Rule("SF006", "medium", "Unsafe HTML rendering", re.compile(r"(?i)\bdangerouslySetInnerHTML\b|\binnerHTML\s*="), "HTML is inserted directly into the document; check its source and sanitization.", "Prefer textContent or framework escaping; sanitize trusted HTML with a maintained library.", (".js", ".jsx", ".ts", ".tsx")),
    Rule("SF007", "low", "Wildcard CORS configuration", re.compile(r"(?i)(Access-Control-Allow-Origin\s*[:=]\s*['\"]\*['\"]|origin\s*:\s*['\"]\*['\"])"), "A wildcard origin policy may expose an endpoint to unintended websites.", "Allow only the specific origins required by the application."),
)

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "dist", "build", "__pycache__", ".next", "vendor"}
MAX_FILE_BYTES = 1_000_000


def iter_source_files(root: Path) -> Iterable[Path]:
    for path in root.rglob("*"):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in {ext for rule in RULES for ext in rule.extensions}:
            try:
                if path.stat().st_size <= MAX_FILE_BYTES:
                    yield path
            except OSError:
                continue


def scan_path(target: str | Path) -> list[Finding]:
    """Scan a source file or directory and return deterministic findings."""
    root = Path(target).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")
    files = [root] if root.is_file() else sorted(iter_source_files(root))
    findings: list[Finding] = []

    for path in files:
        if path.suffix.lower() not in {ext for rule in RULES for ext in rule.extensions}:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line_number, line in enumerate(content.splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith(("#", "//", "*")):
                continue
            for rule in RULES:
                if path.suffix.lower() in rule.extensions and rule.pattern.search(line):
                    findings.append(Finding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        title=rule.title,
                        message=rule.message,
                        file=path.relative_to(root).as_posix() if root.is_dir() else path.name,
                        line=line_number,
                        recommendation=rule.recommendation,
                    ))
    return sorted(findings, key=lambda item: (item.file, item.line, item.rule_id))
