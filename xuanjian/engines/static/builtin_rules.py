"""xuanjian.engines.static.builtin_rules — pure-regex SAST with no external deps.

This is the always-on backbone of the static engine. It never imports semgrep,
nuclei, or any other tool: a missed external dependency must never silence the
builtin coverage. Every match is emitted as a :class:`Finding` with
``confidence = SIMULATED`` because regex matching alone is not exploitation.

Coverage: weak-crypto (MD5/SHA1/ECB/fixed-IV/empty-IV/insecure-random),
hardcoded secrets (sk-/ghp_/github_pat_/AKIA/tp-/password literals),
dangerous functions (eval/exec/pickle.loads/shell=True/innerHTML),
deserialization (pickle/yaml.load/marshal/ObjectInputStream/Fastjson).
Multi-language by file extension. Sample targets use codenames.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from xuanjian.core.contracts import Confidence, Finding, Severity

# ---- language mapping -----------------------------------------------------

_EXT_LANG = {
    ".py": "python", ".pyi": "python",
    ".java": "java", ".kt": "java", ".scala": "java",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "javascript", ".tsx": "javascript",
    ".go": "go",
}


def language_for(path: str | Path) -> str | None:
    """Return the language tag for a file path, or None if unsupported."""
    return _EXT_LANG.get(Path(path).suffix.lower())


# ---- rule model -----------------------------------------------------------


@dataclass(frozen=True)
class BuiltinRule:
    """A single regex-based builtin rule."""

    rule_id: str
    title: str
    severity: Severity
    pattern: str
    languages: tuple[str, ...] | None  # None → applies to every supported language
    cwe: str | None = None
    remediation: str = ""
    tags: tuple[str, ...] = ()

    def compiled(self) -> re.Pattern[str]:
        return re.compile(self.pattern)


# ---- rule catalogue -------------------------------------------------------
# Compact tuple form: (rule_id, title, severity, pattern, languages, cwe,
#                     remediation, tags)
_R = (
    # ── weak-crypto ──────────────────────────────────────────────────────
    ("builtin.weak-crypto.md5", "Weak hash MD5 used (cryptographically broken)",
     Severity.MEDIUM, r"\bmd5\s*\(", None, "CWE-327",
     "Replace MD5 with SHA-256+; for passwords use bcrypt/scrypt/argon2.",
     ("weak-crypto", "md5")),
    ("builtin.weak-crypto.sha1", "Weak hash SHA1 used (collision-prone)",
     Severity.MEDIUM, r"\bsha1\s*\(|\bsha-1\b", None, "CWE-327",
     "Replace SHA1 with SHA-256+ for security-sensitive contexts.",
     ("weak-crypto", "sha1")),
    ("builtin.weak-crypto.ecb", "AES-ECB mode detected (deterministic, leaks patterns)",
     Severity.HIGH,
     r"\bECB\b|MODE_ECB|AES\.ECB|'aes-128-ecb'|\"aes-128-ecb\"", None, "CWE-327",
     "Use GCM or CBC with a random IV; never ECB for confidentiality.",
     ("weak-crypto", "ecb")),
    ("builtin.weak-crypto.fixed-iv", "Hardcoded / fixed IV (IV reuse destroys security)",
     Severity.HIGH,
     r"\biv\s*=\s*[\"'][0-9a-fA-F]{16}[\"']|0x[0-9a-fA-F]{16}\b.*iv"
     r"|nonce\s*=\s*[\"'][0-9a-fA-F]{16}[\"']",
     None, "CWE-329", "Generate a fresh random IV per encryption; never reuse.",
     ("weak-crypto", "iv")),
    ("builtin.weak-crypto.empty-iv", "Empty / zero IV for block cipher",
     Severity.HIGH,
     r"\biv\s*=\s*[\"'][\"']\s*|\biv\s*=\s*None\b|\bIV\s*=\s*bytes\(\s*\)",
     None, "CWE-329", "Use a cryptographically random IV of block-size length.",
     ("weak-crypto", "iv")),
    ("builtin.weak-crypto.insecure-random", "Insecure PRNG (random) in security context",
     Severity.MEDIUM,
     r"\brandom\.(choice|randint|random|randrange|sample)\s*\(|\bMath\.random\s*\(",
     None, "CWE-338",
     "Use secrets.* / os.urandom / crypto.randomBytes for security values.",
     ("weak-crypto", "random")),

    # ── hardcoded secrets ────────────────────────────────────────────────
    ("builtin.hardcoded.openai-key", "Hardcoded OpenAI / similar API key (sk- prefix)",
     Severity.HIGH, r"sk-[A-Za-z0-9_-]{16,}", None, "CWE-798",
     "Move to .env (gitignored) or vault; rotate immediately if ever committed.",
     ("hardcoded", "secret")),
    ("builtin.hardcoded.github-pat", "Hardcoded GitHub token (ghp_/github_pat_)",
     Severity.HIGH, r"ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}", None,
     "CWE-798", "Revoke token at GitHub; store new one in vault / .env.",
     ("hardcoded", "secret")),
    ("builtin.hardcoded.aws-key", "Hardcoded AWS access key id (AKIA prefix)",
     Severity.HIGH, r"\bAKIA[0-9A-Z]{16}\b", None, "CWE-798",
     "Rotate IAM keys; use instance profile / role assumption.",
     ("hardcoded", "secret")),
    ("builtin.hardcoded.tencent-key", "Hardcoded Tencent Cloud / similar key (tp- prefix)",
     Severity.HIGH, r"tp-[a-z0-9]{20,}", None, "CWE-798",
     "Rotate at provider console; load from secret manager.",
     ("hardcoded", "secret")),
    ("builtin.hardcoded.password-literal", "Hardcoded password / secret assignment",
     Severity.HIGH,
     r"(?i)\b(password|passwd|secret|api_key|apikey|access_key|private_key)"
     r"\s*[:=]\s*[\"'][^\"']{4,}[\"']",
     None, "CWE-798",
     "Read credentials from env / secret manager; never commit literals.",
     ("hardcoded", "secret")),

    # ── dangerous functions ──────────────────────────────────────────────
    ("builtin.dangerous.eval", "Use of eval() — arbitrary code execution risk",
     Severity.HIGH, r"\beval\s*\(", None, "CWE-95",
     "Avoid eval; use ast.literal_eval for literals or a proper parser.",
     ("injection", "eval")),
    ("builtin.dangerous.exec", "Use of exec() — arbitrary code execution risk",
     Severity.HIGH, r"\bexec\s*\(", ("python",), "CWE-95",
     "Avoid exec; refactor to explicit logic or ast.literal_eval.",
     ("injection", "exec")),
    ("builtin.dangerous.shell-true", "subprocess with shell=True — command injection risk",
     Severity.HIGH, r"shell\s*=\s*True", ("python",), "CWE-78",
     "Pass argv list with shell=False; sanitize inputs.",
     ("injection", "shell")),
    ("builtin.dangerous.innerhtml", "Assignment to innerHTML — DOM XSS risk",
     Severity.HIGH, r"\.innerHTML\s*=", ("javascript",), "CWE-79",
     "Use textContent or sanitize before insertion.",
     ("xss", "innerhtml")),
    ("builtin.dangerous.document-write", "document.write with concatenation — XSS risk",
     Severity.HIGH, r"document\.write\s*\(", ("javascript",), "CWE-79",
     "Use DOM APIs (textContent) or sanitize input.",
     ("xss", "document-write")),

    # ── deserialization ──────────────────────────────────────────────────
    ("builtin.deser.pickle", "pickle.loads / pickle.load — deserialization RCE risk",
     Severity.CRITICAL, r"\bpickle\.(loads?|Unpickler)\s*\(", ("python",),
     "CWE-502",
     "Use JSON or restrict with custom Unpickler allowing safe types only.",
     ("deserialization", "pickle")),
    ("builtin.deser.yaml-unsafe", "yaml.load without SafeLoader — arbitrary object build",
     Severity.HIGH, r"\byaml\.load\s*\([^)]*\)\s*$", ("python",), "CWE-502",
     "Use yaml.safe_load or pass Loader=yaml.SafeLoader.",
     ("deserialization", "yaml")),
    ("builtin.deser.marshal", "marshal.loads — unsafe deserialization",
     Severity.HIGH, r"\bmarshal\.loads?\s*\(", ("python",), "CWE-502",
     "Avoid marshal for untrusted data; prefer JSON.",
     ("deserialization", "marshal")),
    ("builtin.deser.objectinputstream",
     "ObjectInputStream.readObject — Java deserialization RCE",
     Severity.CRITICAL, r"readObject\s*\(|ObjectInputStream", ("java",),
     "CWE-502",
     "Use a SerializationFilter allow-list; avoid readObject on untrusted.",
     ("deserialization", "java")),
    ("builtin.deser.fastjson", "Fastjson parseObject — known gadget-chain RCE risk",
     Severity.HIGH, r"JSON\.parseObject|fastjson", ("java",), "CWE-502",
     "Pin Fastjson ≥ 1.2.83 or migrate to Jackson with default typing off.",
     ("deserialization", "fastjson")),

    # ── injection helpers (per language) ─────────────────────────────────
    ("builtin.injection.sql-string-format",
     "SQL query built via string formatting — injection risk",
     Severity.HIGH,
     r"(?i)(execute|executemany)\s*\(\s*[\"'`].*(%s|\{|%d|\+|\.format\()",
     ("python",), "CWE-89", "Parameterize: cursor.execute(sql, (params,)).",
     ("injection", "sqli")),
    ("builtin.injection.sql-java-concat",
     "SQL query built via string concatenation — injection risk",
     Severity.HIGH, r"(?i)(createStatement|prepareStatement)\s*\([^)]*\+\s*",
     ("java",), "CWE-89", "Use PreparedStatement with bind variables.",
     ("injection", "sqli")),
    ("builtin.injection.ssrf-requests",
     "HTTP request URL sourced from user input — SSRF risk",
     Severity.MEDIUM,
     r"requests\.(get|post|put|delete|head)\s*\([^,)]*%|requests\.\w+\s*\(.*\.format",
     ("python",), "CWE-918",
     "Validate/allow-list hosts; block private IP ranges; strip redirects.",
     ("injection", "ssrf")),
)

_RULES: tuple[BuiltinRule, ...] = tuple(
    BuiltinRule(rule_id=r[0], title=r[1], severity=r[2], pattern=r[3],
                languages=r[4], cwe=r[5], remediation=r[6], tags=r[7])
    for r in _R
)


def all_rules() -> tuple[BuiltinRule, ...]:
    """Return the immutable builtin rule catalogue."""
    return _RULES


def rules_for_language(lang: str) -> tuple[BuiltinRule, ...]:
    """Return rules applicable to a given language (None-language rules included)."""
    return tuple(r for r in _RULES if r.languages is None or lang in r.languages)


# ---- scanner --------------------------------------------------------------


def _snippet(line: str, span: tuple[int, int], width: int = 80) -> str:
    s, _ = span
    start = max(0, s - 10)
    chunk = line[start:min(len(line), span[1] + 10)].strip()
    if len(chunk) > width:
        chunk = chunk[:width] + "…"
    return chunk


def scan_text(text: str, path: str, lang: str,
              engine_name: str = "static") -> list[Finding]:
    """Scan ``text`` from ``path`` (language ``lang``) and return Findings.

    Findings are SIMULATED — regex match alone is not verification. The
    ``target`` field is set to the path's basename so downstream reports
    never echo customer-controlled absolute paths.
    """
    out: list[Finding] = []
    if not text:
        return out
    rules = rules_for_language(lang)
    if not rules:
        return out
    target_label = Path(path).name
    lines = text.splitlines()
    for rule in rules:
        rx = rule.compiled()
        for lineno, raw in enumerate(lines, start=1):
            if not raw:
                continue
            for m in rx.finditer(raw):
                snippet = _snippet(raw, m.span())
                out.append(Finding(
                    id=f"{rule.rule_id}:{path}:{lineno}:{m.span()[0]}",
                    engine=engine_name,
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    confidence=Confidence.SIMULATED,
                    target=target_label,
                    file=str(path),
                    line=lineno,
                    end_line=lineno,
                    snippet=snippet,
                    description=f"Regex rule `{rule.rule_id}` matched in {lang} source.",
                    evidence=[f"line {lineno}: {snippet}"],
                    cwe=rule.cwe,
                    remediation=rule.remediation,
                    tags=list(rule.tags),
                ))
    return out


def scan_file(path: str | Path, engine_name: str = "static") -> list[Finding]:
    """Scan a single file by path; auto-detects language by extension."""
    p = Path(path)
    lang = language_for(p)
    if lang is None:
        return []
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_text(text, str(p), lang, engine_name=engine_name)


def scan_tree(root: str | Path, engine_name: str = "static",
              *, max_files: int = 2000) -> list[Finding]:
    """Walk a directory tree and scan every supported file (bounded)."""
    root_p = Path(root)
    if not root_p.exists():
        return []
    out: list[Finding] = []
    seen = 0
    try:
        for p in root_p.rglob("*"):
            if not p.is_file() or language_for(p) is None:
                continue
            if seen >= max_files:
                break
            seen += 1
            out.extend(scan_file(p, engine_name=engine_name))
    except OSError:
        pass
    return out


def _self_check() -> dict[str, Any]:
    """Internal smoke entry — returns rule counts for quick introspection."""
    return {
        "rules_total": len(_RULES),
        "by_language": {
            lang: len(rules_for_language(lang))
            for lang in ("python", "java", "javascript", "go")
        },
    }


__all__ = [
    "BuiltinRule", "all_rules", "language_for", "rules_for_language",
    "scan_file", "scan_text", "scan_tree",
]
