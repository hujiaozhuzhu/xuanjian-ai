"""tests.engines.test_mobile — manifest auditor + engine smoke."""
from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

import pytest

from xuanjian.core.contracts import (
    Confidence,
    ScanContext,
    Severity,
    Target,
    TargetKind,
)
from xuanjian.engines.mobile.engine import MobileEngine
from xuanjian.engines.mobile.frida_hooks import (
    HOOK_TEMPLATES,
    list_kinds,
    render,
    render_all,
)
from xuanjian.engines.mobile.manifest_audit import audit_manifest

# ─────────────────────────── manifest fixtures ────────────────────────────


VULN_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">

    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.READ_SMS" />
    <uses-permission android:name="android.permission.SEND_SMS" />
    <uses-permission android:name="android.permission.RECEIVE_SMS" />
    <uses-permission android:name="android.permission.READ_CONTACTS" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.RECORD_AUDIO" />

    <application
        android:allowBackup="true"
        android:debuggable="true"
        android:usesCleartextTraffic="true">

        <activity android:name=".MainActivity"
                  android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>

        <service android:name=".SecretService"
                 android:exported="true" />
    </application>
</manifest>
"""


CLEAN_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">
    <uses-permission android:name="android.permission.INTERNET" />
    <application
        android:allowBackup="false"
        android:debuggable="false"
        android:usesCleartextTraffic="false">
        <activity android:name=".MainActivity"
                  android:exported="false" />
    </application>
</manifest>
"""


# ─────────────────────────── manifest_audit ───────────────────────────────


def test_audit_manifest_flags_vuln():
    findings = audit_manifest(VULN_MANIFEST)
    rule_ids = {f.rule_id for f in findings}

    assert "mobile.manifest.debuggable" in rule_ids
    assert "mobile.manifest.allow-backup" in rule_ids
    assert "mobile.manifest.cleartext" in rule_ids
    assert "mobile.manifest.exported-unprotected" in rule_ids
    assert "mobile.manifest.over-privileged" in rule_ids

    # Honest labels — all manifest findings are VERIFIED_LOCAL (text-checked).
    for f in findings:
        if f.rule_id == "mobile.manifest.over-privileged":
            assert f.confidence == Confidence.SIMULATED
        else:
            assert f.confidence == Confidence.VERIFIED_LOCAL


def test_audit_manifest_clean_no_high():
    findings = audit_manifest(CLEAN_MANIFEST)
    highs = [f for f in findings if f.severity == Severity.HIGH]
    assert highs == [], "clean manifest should not produce HIGH findings"
    rule_ids = {f.rule_id for f in findings}
    assert "mobile.manifest.debuggable" not in rule_ids
    assert "mobile.manifest.allow-backup" not in rule_ids
    assert "mobile.manifest.cleartext" not in rule_ids
    assert "mobile.manifest.exported-unprotected" not in rule_ids


def test_audit_manifest_empty_yields_manual_required():
    findings = audit_manifest("")
    assert len(findings) == 1
    assert findings[0].confidence == Confidence.MANUAL_REQUIRED
    assert findings[0].rule_id == "mobile.manifest.empty"


def test_audit_manifest_exported_with_permission_not_flagged():
    xml = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">
    <application>
        <service android:name=".S" android:exported="true"
                 android:permission="com.example.PERMISSION" />
    </application>
</manifest>"""
    findings = audit_manifest(xml)
    rule_ids = {f.rule_id for f in findings}
    assert "mobile.manifest.exported-unprotected" not in rule_ids


# ─────────────────────────── frida hooks ──────────────────────────────────


def test_frida_hook_list_kinds():
    kinds = set(list_kinds())
    assert kinds == {"ssl_pin", "root", "debugger"}


def test_frida_hook_render_returns_string():
    snippet = render("ssl_pin")
    assert snippet
    assert "Java.perform" in snippet
    # Codename package only.
    assert "com.example.app" in snippet


def test_frida_hook_render_unknown_returns_none():
    assert render("does-not-exist") is None


def test_frida_hook_render_all():
    out = render_all()
    assert set(out.keys()) == set(HOOK_TEMPLATES.keys())
    for v in out.values():
        assert isinstance(v, str) and v


# ─────────────────────────── MobileEngine ─────────────────────────────────


@pytest.fixture()
def fake_apk(tmp_path: Path) -> Path:
    """Build a minimal valid zip with a text AndroidManifest.xml + signature."""
    apk = tmp_path / "demo.apk"
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", VULN_MANIFEST)
        zf.writestr("classes.dex", b"fake-dex")
        zf.writestr("META-INF/CERT.RSA", b"fake-rsa")
        zf.writestr("META-INF/CERT.SF", b"fake-sf")
    return apk


def test_mobile_engine_capabilities_and_name():
    eng = MobileEngine()
    assert eng.name == "mobile"
    caps = eng.capabilities()
    for cap in ("mobile", "apk", "ipa", "unpack", "manifest"):
        assert cap in caps


def test_mobile_engine_is_available_reflects_tools():
    eng = MobileEngine()
    has_tool = bool(shutil.which("apktool") or shutil.which("jadx"))
    assert eng.is_available() is has_tool


def test_mobile_engine_builtin_zip_checks(fake_apk: Path):
    eng = MobileEngine()
    ctx = ScanContext(
        scan_id="t-mobile-1",
        targets=[Target(kind=TargetKind.APK, path=str(fake_apk))],
        engines=["mobile"],
    )
    progress = []
    findings = list(eng.run(ctx, progress.append))
    assert findings, "expected builtin zip-check findings"
    rule_ids = {f.rule_id for f in findings}
    # Manifest present as text → audit runs.
    assert "mobile.manifest.debuggable" in rule_ids
    assert "mobile.manifest.allow-backup" in rule_ids
    # Signature file present → no sig-missing finding.
    assert "mobile.sig.missing" not in rule_ids
    # Progress done event fired.
    assert progress and progress[-1].phase == "done"


def test_mobile_engine_missing_target(tmp_path: Path):
    eng = MobileEngine()
    ctx = ScanContext(
        scan_id="t-mobile-missing",
        targets=[Target(kind=TargetKind.APK, path=str(tmp_path / "nope.apk"))],
        engines=["mobile"],
    )
    findings = list(eng.run(ctx, lambda _p: None))
    assert any(f.rule_id == "mobile.target-missing" for f in findings)


def test_mobile_engine_invalid_zip(tmp_path: Path):
    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"not a zip file")
    eng = MobileEngine()
    ctx = ScanContext(
        scan_id="t-mobile-bad-zip",
        targets=[Target(kind=TargetKind.APK, path=str(bad))],
        engines=["mobile"],
    )
    findings = list(eng.run(ctx, lambda _p: None))
    assert any(f.rule_id == "mobile.zip.invalid" for f in findings)


def test_mobile_engine_skips_non_apk_targets():
    eng = MobileEngine()
    ctx = ScanContext(
        scan_id="t-mobile-noop",
        targets=[Target(kind=TargetKind.URL, url="https://example.com/")],
        engines=["mobile"],
    )
    progress = []
    findings = list(eng.run(ctx, progress.append))
    assert findings == []
    assert progress[-1].phase == "done"


def test_mobile_engine_emits_skip_when_no_tools(fake_apk: Path, monkeypatch):
    """When no apktool/jadx, engine yields the tools.skip finding."""
    monkeypatch.setattr("shutil.which", lambda _name: None)
    eng = MobileEngine()
    ctx = ScanContext(
        scan_id="t-mobile-skip",
        targets=[Target(kind=TargetKind.APK, path=str(fake_apk))],
        engines=["mobile"],
    )
    findings = list(eng.run(ctx, lambda _p: None))
    assert any(f.rule_id == "mobile.tools.skip" for f in findings)
