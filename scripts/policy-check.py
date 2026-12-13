#!/usr/bin/env python3
"""Deterministic policy guard enforcing repo-wide /correct invariants.

Each violation names the offending path:line, the anti-pattern, and the exact
structural replacement so agents fix the root cause rather than suppressing it.
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
THIS_FILE = Path(__file__).resolve()

SCAN_DIRS = ("src", "tests", "python", "opencode", "npm", "scripts")
CODE_EXTS = {".rs", ".py", ".js", ".cjs", ".mjs", ".sh"}

HARDCODED_PATH_RE = re.compile(r"(/Users/|/home/|/opt/homebrew/)")
HOME_EXE_RE = re.compile(r"~/(?:bin/wire|\.local/bin/codex)")
SIGNAL_UNSAFE_CALLEES = {
    "_cleanup_live",
    "_unlink_live",
    "_unlink_identity",
    "unlink",
    "rmdir",
    "remove",
}


def iter_code_files():
    for rel_dir in SCAN_DIRS:
        base = ROOT / rel_dir
        if not base.exists():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file() or path.resolve() == THIS_FILE:
                continue
            if path.suffix in CODE_EXTS or (rel_dir == "python" and path.suffix == ""):
                yield path


def check_hardcoded_paths(path: Path, text: str, errors: list[str]) -> None:
    rel = path.relative_to(ROOT)
    for lineno, line in enumerate(text.splitlines(), 1):
        if m := HARDCODED_PATH_RE.search(line):
            errors.append(
                f"{rel}:{lineno}: hardcoded machine/operator path '{m.group(1)}'. "
                "Fix: derive paths from WIRE_DIR, WIRE_BIN, dirs::home_dir(), or os.path.expanduser('~')."
            )


def check_nakata_spool_drift(path: Path, text: str, errors: list[str]) -> None:
    rel = path.relative_to(ROOT).as_posix()
    if rel.startswith("tests/"):
        return
    if rel == "opencode/wire-inbox.js":
        if ".nakata" in text and "overrideRoot" not in text and "!process.env.WIRE_OPENCODE_SPOOL_DIR" not in text:
            errors.append(
                f"{rel}: unguarded '.nakata' spool path ignores WIRE_OPENCODE_SPOOL_DIR. "
                "Fix: use process.env.WIRE_OPENCODE_SPOOL_DIR || join(homedir(), '.wire', 'opencode') and gate any legacy '.nakata' lookup behind unset override."
            )
        return

    for lineno, line in enumerate(text.splitlines(), 1):
        if ".nakata" in line:
            errors.append(
                f"{rel}:{lineno}: legacy '.nakata' path outside OpenCode fallback. "
                "Fix: route via WIRE_DIR (~/.wire) or WIRE_OPENCODE_SPOOL_DIR (~/.wire/opencode)."
            )


def check_python_unoverridable_bins(path: Path, text: str, errors: list[str]) -> None:
    if path.parent.name != "python":
        return
    rel = path.relative_to(ROOT)
    for lineno, line in enumerate(text.splitlines(), 1):
        if ("subprocess." in line or "SourceFileLoader(" in line) and HOME_EXE_RE.search(line):
            errors.append(
                f"{rel}:{lineno}: hardcoded binary path in subprocess/loader call. "
                "Fix: use WIRE_BIN (os.environ.get('WIRE_BIN') or sibling/shutil.which('wire')) or CODEX_BIN instead of literal '~/bin/wire' / '~/.local/bin/codex'."
            )


def check_identity_store_isolation(path: Path, text: str, errors: list[str]) -> None:
    if path.relative_to(ROOT).as_posix() != "src/identity.rs":
        return
    lines = text.splitlines()
    # Keep track of the enclosing `fn <name>` up to `mod tests {`.
    current_fn = "<module>"
    fn_re = re.compile(r"^\s*(?:pub\s+)?fn\s+([a-zA-Z0-9_]+)\s*\(")
    for lineno, line in enumerate(lines, 1):
        if line.strip().startswith("mod tests"):
            break
        if m := fn_re.match(line):
            current_fn = m.group(1)
        if "dirs::home_dir" in line and current_fn != "new":
            errors.append(
                f"src/identity.rs:{lineno}: direct dirs::home_dir() inside '{current_fn}'. "
                "Fix: store home-derived paths in IdentityStore::new() and read self.default_path / self.wire_root so IdentityStore::with_dir() stays isolated in tests."
            )


def _callee_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def check_python_signal_handlers(path: Path, text: str, errors: list[str]) -> None:
    if path.parent.name != "python":
        return
    rel = path.relative_to(ROOT)
    tree = ast.parse(text, filename=str(rel))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "signal"
            and node.func.attr == "signal"
            and len(node.args) >= 2
        ):
            handler = node.args[1]
            target_name = _callee_name(handler)
            unsafe_in_lambda = isinstance(handler, ast.Lambda) and any(
                isinstance(sub, ast.Call) and _callee_name(sub.func) in SIGNAL_UNSAFE_CALLEES
                for sub in ast.walk(handler.body)
            )
            if target_name in SIGNAL_UNSAFE_CALLEES or unsafe_in_lambda:
                errors.append(
                    f"{rel}:{node.lineno}: unsafe cleanup/IO handler registered in signal.signal(...). "
                    "Fix: signal handlers must only set a flag or call sys.exit(0); perform socket/file cleanup in finally or atexit to avoid signal deadlock."
                )


def main() -> int:
    errors: list[str] = []
    for path in iter_code_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        check_hardcoded_paths(path, text, errors)
        check_nakata_spool_drift(path, text, errors)
        check_python_unoverridable_bins(path, text, errors)
        check_identity_store_isolation(path, text, errors)
        if path.parent.name == "python":
            check_python_signal_handlers(path, text, errors)

    if errors:
        sys.stderr.write("policy-check failed:\n")
        for err in errors:
            sys.stderr.write(f"  - {err}\n")
        return 1

    print(f"policy-check ok ({len(list(iter_code_files()))} files scanned)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
