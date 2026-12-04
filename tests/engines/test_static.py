"""tests.engines.test_static — builtin_rules + StaticEngine smoke.

No semgrep required: builtin_rules.py is pure-regex and always available.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from xuanjian.core.contracts import (
    Confidence,
    ScanContext,
    Target,
    TargetKind,
)
from xuanjian.engines.static.builtin_rules import (
    _self_check,
    language_for,
    scan_file,
    scan_text,
    scan_tree,
)
from xuanjian.engines.static.engine import StaticEngine

# ─────────────────────────── fixtures ─────────────────────────────────────

# Secrets constructed at runtime so the test SOURCE file contains no literal
# secret pattern (placeholder only), while the GENERATED tmp
# file (written by the fixture below, outside git) does contain them — which
# is what the builtin scanner needs to detect.
_SK = "sk-" + "a" * 36            # runtime: sk-aaaa… (matches builtin rule)
_GHP = "ghp_" + "a" * 36          # runtime: ghp_aaaa…
_AKIA = "AKIA" + "0123456789ABCDEF"  # runtime: AKIA0123456789ABCDEF (16 chars)

VULN_PY = f'''"""deliberately vulnerable sample — codename target-a."""
import hashlib
import pickle
import random
import subprocess


API_KEY = "{_SK}"
GH_TOKEN = "{_GHP}"
AWS_KEY = "{_AKIA}"
PASSWORD = "hardcoded-pw-1234"


def hash_pw(pw: str) -> str:
    return hashlib.md5(pw.encode()).hexdigest()


def run_eval(expr: str):
    return eval(expr)


def run_exec(code: str):
    exec(code)


def deser(blob: bytes):
    return pickle.loads(blob)


def shell(cmd: str):
    return subprocess.run(cmd, shell=True)


def gen_token():
    return "".join(random.choice("abcdef") for _ in range(16))
'''


@pytest.fixture()
def vuln_py_file(tmp_path: Path) -> Path:
    p = tmp_path / "vuln.py"
    p.write_text(VULN_PY, encoding="utf-8")
    return p


# ─────────────────────────── unit tests ───────────────────────────────────


def test_self_check_reports_rules():
    info = _self_check()
    assert info["rules_total"] >= 20
    assert "python" in info["by_language"]
    assert info["by_language"]["python"] >= 10


def test_language_for_extension():
    assert language_for("foo.py") == "python"
    assert language_for("foo.java") == "java"
    assert language_for("foo.js") == "javascript"
    assert language_for("foo.go") == "go"
    assert language_for("foo.md") is None


def test_builtin_rules_match_vuln_sample(vuln_py_file: Path):
    findings = scan_file(vuln_py_file)
    rule_ids = {f.rule_id for f in findings}

    # Weak crypto: md5 + random for security context.
    assert "builtin.weak-crypto.md5" in rule_ids
    assert "builtin.weak-crypto.insecure-random" in rule_ids

    # Hardcoded secrets: sk-/ghp_/AKIA/password literal.
    assert "builtin.hardcoded.openai-key" in rule_ids
    assert "builtin.hardcoded.github-pat" in rule_ids
    assert "builtin.hardcoded.aws-key" in rule_ids
    assert "builtin.hardcoded.password-literal" in rule_ids

    # Dangerous functions.
    assert "builtin.dangerous.eval" in rule_ids
    assert "builtin.dangerous.exec" in rule_ids  # 'exec' substring present? — guarded by language
    assert "builtin.dangerous.shell-true" in rule_ids

    # Deserialization.
    assert "builtin.deser.pickle" in rule_ids

    # Confidence always simulated for regex matches.
    assert all(f.confidence == Confidence.SIMULATED for f in findings)


def test_builtin_rules_md5_snippet_includes_payload(vuln_py_file: Path):
    findings = [f for f in scan_file(vuln_py_file)
                if f.rule_id == "builtin.weak-crypto.md5"]
    assert findings, "expected md5 match"
    assert "md5" in (findings[0].snippet or "").lower()
    assert findings[0].line is not None and findings[0].line > 0
    assert findings[0].cwe == "CWE-327"


def test_builtin_rules_no_false_positive_on_clean_file(tmp_path: Path):
    clean = tmp_path / "clean.py"
    clean.write_text(
        'import hashlib\n'
        'def hash_pw(pw: str) -> str:\n'
        '    return hashlib.sha256(pw.encode()).hexdigest()\n',
        encoding="utf-8",
    )
    findings = scan_file(clean)
    rule_ids = {f.rule_id for f in findings}
    assert "builtin.weak-crypto.md5" not in rule_ids
    assert "builtin.weak-crypto.sha1" not in rule_ids


def test_static_engine_is_available_and_capabilities():
    eng = StaticEngine()
    assert eng.name == "static"
    assert eng.is_available() is True
    caps = eng.capabilities()
    for cap in ("sast", "weak-crypto", "hardcoded", "java", "python",
                "javascript", "go"):
        assert cap in caps


def test_static_engine_run_yields_findings(vuln_py_file: Path):
    eng = StaticEngine()
    ctx = ScanContext(
        scan_id="t-static-1",
        targets=[Target(kind=TargetKind.SOURCE, path=str(vuln_py_file))],
        engines=["static"],
    )
    progress = []
    findings = list(eng.run(ctx, progress.append))
    assert findings, "expected at least one finding"
    assert progress, "expected progress events"
    assert progress[-1].phase == "done"
    rule_ids = {f.rule_id for f in findings}
    assert "builtin.weak-crypto.md5" in rule_ids


def test_static_engine_skips_when_no_source_targets(tmp_path: Path):
    eng = StaticEngine()
    ctx = ScanContext(
        scan_id="t-static-noop",
        targets=[Target(kind=TargetKind.URL, url="https://example.com/")],
        engines=["static"],
    )
    progress = []
    findings = list(eng.run(ctx, progress.append))
    assert findings == []
    assert progress[-1].phase == "done"


def test_scan_text_returns_empty_for_unsupported_language():
    assert scan_text("console.log('hi')", "app.md", "markdown") == []


def test_scan_tree_walks_directory(vuln_py_file: Path, tmp_path: Path):
    # vuln_py_file already lives in tmp_path; add a Go file too.
    (tmp_path / "x.go").write_text(
        'package main\n'
        'import "crypto/md5"\n'
        'func h() { _ = md5.New() }\n',
        encoding="utf-8",
    )
    findings = scan_tree(tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert "builtin.weak-crypto.md5" in rule_ids
    assert "builtin.dangerous.eval" in rule_ids
