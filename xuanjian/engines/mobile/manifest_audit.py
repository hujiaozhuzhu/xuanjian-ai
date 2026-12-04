"""xuanjian.engines.mobile.manifest_audit — AndroidManifest.xml static auditor.

Parses the textual AndroidManifest.xml produced by ``apktool d`` (or a plain
string copy of one) and flags the common manifest-level issues:

- exported components without permission protection
- ``android:allowBackup="true"``
- ``android:debuggable="true"``
- ``android:usesCleartextTraffic="true"``
- overly broad permission grants (``READ_CONTACTS`` + ``SEND_SMS`` etc.)
- ``android:noHistory`` / ``android:taskAffinity`` oddities are NOT flagged
  here — too noisy; left to manual review.

The parser is intentionally permissive — malformed manifests degrade to a
single MANUAL_REQUIRED finding rather than raising.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from xuanjian.core.contracts import Confidence, Finding, Severity

# Component tags that can carry android:exported.
_COMPONENT_TAGS = (
    "activity", "activity-alias", "service", "receiver", "provider",
)

# Permissions that, when combined with network access, suggest over-privilege.
_SENSITIVE_PERMISSIONS = (
    "READ_CONTACTS", "WRITE_CONTACTS", "READ_SMS", "SEND_SMS",
    "RECEIVE_SMS", "READ_CALL_LOG", "WRITE_CALL_LOG",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
    "RECORD_AUDIO", "CAMERA", "READ_PHONE_STATE",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
)


@dataclass
class _Component:
    tag: str
    name: str
    exported: bool
    has_permission: bool
    raw: str


def _strip_comments(xml: str) -> str:
    return re.sub(r"<!--.*?-->", "", xml, flags=re.DOTALL)


def _find_components(xml: str) -> list[_Component]:
    out: list[_Component] = []
    # Match opening component tag through its matching close — simple regex.
    for tag in _COMPONENT_TAGS:
        for m in re.finditer(rf"<{tag}\b([^>]*?)(?:/>|>)", xml, flags=re.DOTALL):
            attrs = m.group(1) or ""
            name = _attr(attrs, "android:name") or "(anonymous)"
            exported = _attr(attrs, "android:exported")
            exported_bool = exported.lower() == "true" if exported else False
            has_perm = bool(_attr(attrs, "android:permission"))
            out.append(_Component(
                tag=tag, name=name, exported=exported_bool,
                has_permission=has_perm, raw=m.group(0),
            ))
    return out


def _attr(attrs: str, name: str) -> str | None:
    m = re.search(rf'{re.escape(name)}\s*=\s*"([^"]*)"', attrs)
    return m.group(1) if m else None


def _uses_permission_set(xml: str) -> set[str]:
    perms: set[str] = set()
    for m in re.finditer(r"<uses-permission\b[^>]*?android:name=\"([^\"]+)\"", xml):
        perms.add(m.group(1))
    return perms


def audit_manifest(xml: str, *, target: str = "AndroidManifest.xml",
                   engine: str = "mobile") -> list[Finding]:
    """Audit a textual AndroidManifest.xml; never raises."""
    if not xml or not xml.strip():
        return [Finding(
            id=f"mobile.manifest.empty:{target}",
            engine=engine,
            rule_id="mobile.manifest.empty",
            title="AndroidManifest.xml empty or unreadable",
            severity=Severity.INFO,
            confidence=Confidence.MANUAL_REQUIRED,
            target=target,
            description="Manifest text was empty; cannot audit.",
            tags=["manifest", "unreachable"],
        )]

    try:
        text = _strip_comments(xml)
        components = _find_components(text)
        perms = _uses_permission_set(text)
    except Exception:  # noqa: BLE001
        return [Finding(
            id=f"mobile.manifest.parse-error:{target}",
            engine=engine,
            rule_id="mobile.manifest.parse-error",
            title="AndroidManifest.xml parse error",
            severity=Severity.INFO,
            confidence=Confidence.MANUAL_REQUIRED,
            target=target,
            description="Regex parse failed; manual review required.",
            tags=["manifest", "parse-error"],
        )]

    out: list[Finding] = []

    # ── debuggable / allowBackup / cleartext ─────────────────────────────
    if re.search(r'android:debuggable\s*=\s*"true"', text):
        out.append(Finding(
            id=f"mobile.manifest.debuggable:{target}",
            engine=engine,
            rule_id="mobile.manifest.debuggable",
            title="android:debuggable=true — debug builds in production",
            severity=Severity.HIGH,
            confidence=Confidence.VERIFIED_LOCAL,
            target=target,
            description="App is debuggable; arbitrary JVM attach possible.",
            cwe="CWE-489",
            remediation="Set android:debuggable=false (or omit) in release builds.",
            tags=["manifest", "debuggable"],
        ))

    if re.search(r'android:allowBackup\s*=\s*"true"', text):
        out.append(Finding(
            id=f"mobile.manifest.allow-backup:{target}",
            engine=engine,
            rule_id="mobile.manifest.allow-backup",
            title="android:allowBackup=true — app data exfil via adb backup",
            severity=Severity.MEDIUM,
            confidence=Confidence.VERIFIED_LOCAL,
            target=target,
            description="Backup enabled — sensitive data exfiltrable by anyone with USB access.",
            cwe="CWE-530",
            remediation="Set android:allowBackup=false for apps holding secrets.",
            tags=["manifest", "backup"],
        ))

    if re.search(r'android:usesCleartextTraffic\s*=\s*"true"', text):
        out.append(Finding(
            id=f"mobile.manifest.cleartext:{target}",
            engine=engine,
            rule_id="mobile.manifest.cleartext",
            title="android:usesCleartextTraffic=true — MITM risk",
            severity=Severity.HIGH,
            confidence=Confidence.VERIFIED_LOCAL,
            target=target,
            description="Cleartext HTTP allowed — credentials / sessions sniffable.",
            cwe="CWE-319",
            remediation="Set usesCleartextTraffic=false; use HTTPS only.",
            tags=["manifest", "cleartext"],
        ))

    # ── exported components without permission ───────────────────────────
    for comp in components:
        if comp.exported and not comp.has_permission:
            out.append(Finding(
                id=f"mobile.manifest.exported-unprotected:{target}:{comp.tag}:{comp.name}",
                engine=engine,
                rule_id="mobile.manifest.exported-unprotected",
                title=f"Exported {comp.tag} without permission: {comp.name}",
                severity=Severity.HIGH,
                confidence=Confidence.VERIFIED_LOCAL,
                target=target,
                description=(
                    f"{comp.tag} `{comp.name}` is exported (android:exported=true) "
                    "without an android:permission guard — other apps can invoke it."
                ),
                evidence=[comp.raw[:200]],
                cwe="CWE-926",
                remediation=(
                    "Set android:permission on the component or remove "
                    "android:exported=true."
                ),
                tags=["manifest", "exported", comp.tag],
            ))

    # ── over-privileged permissions ──────────────────────────────────────
    sensitive_present = {p for p in _SENSITIVE_PERMISSIONS
                         if any(p in granted for granted in perms)}
    if len(sensitive_present) >= 4:
        out.append(Finding(
            id=f"mobile.manifest.over-privileged:{target}",
            engine=engine,
            rule_id="mobile.manifest.over-privileged",
            title=f"Over-privileged: {len(sensitive_present)} sensitive permissions",
            severity=Severity.MEDIUM,
            confidence=Confidence.SIMULATED,
            target=target,
            description=(
                f"App requests {len(sensitive_present)} sensitive permissions: "
                + ", ".join(sorted(sensitive_present))
            ),
            evidence=sorted(sensitive_present),
            cwe="CWE-250",
            remediation="Drop permissions not strictly required; request at runtime.",
            tags=["manifest", "over-privileged"],
        ))

    return out


__all__ = ["audit_manifest"]
