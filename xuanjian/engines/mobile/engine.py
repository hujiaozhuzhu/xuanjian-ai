"""xuanjian.engines.mobile.engine — APK/IPA unpack + audit adapter.

Capabilities: ``mobile``, ``apk``, ``ipa``, ``unpack``, ``manifest``.

``is_available()`` requires at least one of ``apktool`` / ``jadx`` on PATH AND
a target whose extension is ``.apk`` / ``.ipa``. Even when unavailable, the
engine yields a MANUAL_REQUIRED finding describing the skip and (for APK
targets) a basic builtin ZIP-based check that does not need apktool.
"""
from __future__ import annotations

import shutil
import subprocess
import zipfile
from collections.abc import Iterable
from pathlib import Path

from xuanjian.core.contracts import (
    Confidence,
    Engine,
    Finding,
    Progress,
    ScanContext,
    Severity,
    Target,
    TargetKind,
)
from xuanjian.engines.mobile.manifest_audit import audit_manifest

_UNPACK_TIMEOUT = 300


class MobileEngine(Engine):
    """Mobile (APK / IPA) unpacking + manifest + source audit."""

    name = "mobile"

    def capabilities(self) -> list[str]:
        return ["mobile", "apk", "ipa", "unpack", "manifest"]

    def is_available(self) -> bool:
        """Mobile full pipeline needs apktool or jadx; builtin zip fallback
        is reported via a separate finding regardless of this result."""
        has_tool = bool(shutil.which("apktool") or shutil.which("jadx"))
        return has_tool

    def run(self, ctx: ScanContext, emit) -> Iterable[Finding]:
        emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="start",
                      message="mobile engine starting"))
        targets = [t for t in ctx.targets if t.kind in (TargetKind.APK, TargetKind.IPA)]
        if not targets:
            emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="done",
                          message="no APK/IPA targets"))
            return

        findings: list[Finding] = []
        for idx, t in enumerate(targets, start=1):
            emit(Progress(
                scan_id=ctx.scan_id, engine=self.name, phase="running",
                current=idx, total=len(targets),
                message=f"unpack+audit {t.path}",
            ))
            findings.extend(self._process_one(t, ctx))

        if not self.is_available():
            findings.append(Finding(
                id=f"mobile.tools.skip:{ctx.scan_id}",
                engine=self.name,
                rule_id="mobile.tools.skip",
                title="apktool / jadx not found — full pipeline skipped",
                severity=Severity.INFO,
                confidence=Confidence.MANUAL_REQUIRED,
                description=(
                    "Neither apktool nor jadx is on PATH. "
                    "Builtin zip-based checks still ran. Install apktool for "
                    "deep manifest / smali audit, or jadx for Java source audit."
                ),
                remediation="Install apktool + jadx; re-run on target app.",
                tags=["mobile", "skipped"],
            ))

        emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="done",
                      current=len(targets), total=len(targets),
                      message=f"mobile done: {len(findings)} findings"))
        yield from findings

    # -- per-target ---------------------------------------------------------

    def _process_one(self, target: Target, ctx: ScanContext) -> list[Finding]:
        path = target.path
        if not path:
            return []
        p = Path(path)
        if not p.exists() or not p.is_file():
            return [Finding(
                id=f"mobile.target-missing:{path}",
                engine=self.name,
                rule_id="mobile.target-missing",
                title=f"Target file not found: {path}",
                severity=Severity.INFO,
                confidence=Confidence.MANUAL_REQUIRED,
                description="Target APK/IPA does not exist or is not a file.",
                tags=["mobile", "missing"],
            )]

        out: list[Finding] = []
        # Built-in ZIP-based basic checks (always run, no apktool needed for APK).
        out.extend(self._builtin_zip_checks(p))

        # Full unpack if a tool is available.
        if self.is_available():
            unpack_dir = self._unpack(p, ctx)
            if unpack_dir is not None and unpack_dir.exists():
                out.extend(self._audit_unpacked(unpack_dir, target))
            else:
                out.append(Finding(
                    id=f"mobile.unpack.skip:{p.name}",
                    engine=self.name,
                    rule_id="mobile.unpack.skip",
                    title=f"Unpack skipped for {p.name}",
                    severity=Severity.INFO,
                    confidence=Confidence.MANUAL_REQUIRED,
                    description="Unpack tool returned non-zero or timed out.",
                    remediation="Verify tool install and APK integrity.",
                    tags=["mobile", "unpack", "skipped"],
                ))
        return out

    # -- builtin zip checks -------------------------------------------------

    def _builtin_zip_checks(self, apk: Path) -> list[Finding]:
        """Pure-ZIP checks: list entries, look for manifest, signature info."""
        out: list[Finding] = []
        try:
            with zipfile.ZipFile(apk) as zf:
                names = zf.namelist()
        except (zipfile.BadZipFile, OSError) as exc:
            return [Finding(
                id=f"mobile.zip.invalid:{apk.name}",
                engine=self.name,
                rule_id="mobile.zip.invalid",
                title=f"APK not a valid zip: {apk.name}",
                severity=Severity.MEDIUM,
                confidence=Confidence.VERIFIED_LOCAL,
                target=apk.name,
                description=f"zipfile.BadZipFile: {exc}",
                remediation="Confirm target is a valid APK; verify transfer integrity.",
                tags=["mobile", "zip"],
            )]

        # Look for any text-readable AndroidManifest.xml — if present as raw
        # XML (rare for release APKs but common for apktool output), audit it.
        manifest_entry = None
        for n in names:
            base = n.rsplit("/", 1)[-1]
            if base.lower() == "androidmanifest.xml":
                manifest_entry = n
                break

        if manifest_entry is not None:
            try:
                with zipfile.ZipFile(apk) as zf:
                    data = zf.read(manifest_entry)
                # Release APK manifests are AXML binary; only audit if text.
                text = data.decode("utf-8", errors="strict")
                out.extend(audit_manifest(text, target=apk.name, engine=self.name))
            except (UnicodeDecodeError, OSError):
                out.append(Finding(
                    id=f"mobile.manifest.binary:{apk.name}",
                    engine=self.name,
                    rule_id="mobile.manifest.binary",
                    title="AndroidManifest.xml is binary AXML — needs apktool",
                    severity=Severity.INFO,
                    confidence=Confidence.MANUAL_REQUIRED,
                    target=apk.name,
                    description=(
                        "Manifest is compiled AXML. Install apktool to decode "
                        "and run the manifest auditor."
                    ),
                    remediation="Install apktool; engine will decode on next run.",
                    tags=["mobile", "manifest", "binary"],
                ))

        # Signature files presence.
        sig_files = [n for n in names if n.startswith("META-INF/")
                     and (n.endswith(".RSA") or n.endswith(".DSA")
                          or n.endswith(".EC") or n.endswith(".SF"))]
        if not sig_files:
            out.append(Finding(
                id=f"mobile.sig.missing:{apk.name}",
                engine=self.name,
                rule_id="mobile.sig.missing",
                title=f"No META-INF signature files in {apk.name}",
                severity=Severity.MEDIUM,
                confidence=Confidence.VERIFIED_LOCAL,
                target=apk.name,
                description=(
                    "APK has no v1 (JAR) signature files under META-INF/. "
                    "May be v2/v3-only signed or unsigned — verify with apksigner."
                ),
                remediation="Run apksigner verify --verbose <apk>; require signed releases.",
                tags=["mobile", "signature"],
            ))

        # Sensitive file paths present in APK root?
        sensitive = [n for n in names if n.endswith((".env", ".pem", ".key", ".p12"))
                     or "/.env" in n]
        for s in sensitive:
            out.append(Finding(
                id=f"mobile.bundled-secret:{apk.name}:{s}",
                engine=self.name,
                rule_id="mobile.bundled-secret",
                title=f"Bundled sensitive file in APK: {s}",
                severity=Severity.HIGH,
                confidence=Confidence.VERIFIED_LOCAL,
                target=apk.name,
                file=s,
                description="APK packages a credential / key file under its assets.",
                evidence=[f"entry: {s}"],
                cwe="CWE-798",
                remediation="Remove secrets from app bundle; load from server / KeyStore.",
                tags=["mobile", "hardcoded", "bundled"],
            ))
        return out

    # -- unpack -------------------------------------------------------------

    def _unpack(self, apk: Path, ctx: ScanContext) -> Path | None:
        out_dir = ctx.workspace / "mobile_unpacked" / apk.stem
        out_dir.mkdir(parents=True, exist_ok=True)
        apktool = shutil.which("apktool")
        jadx = shutil.which("jadx")
        if apktool:
            ok = self._run_subprocess(
                [apktool, "d", "-f", "-o", str(out_dir / "apktool"), str(apk)],
                _UNPACK_TIMEOUT,
            )
            if ok:
                return out_dir / "apktool"
        if jadx:
            ok = self._run_subprocess(
                [jadx, "-d", str(out_dir / "jadx"), str(apk)],
                _UNPACK_TIMEOUT,
            )
            if ok:
                return out_dir / "jadx"
        return None

    @staticmethod
    def _run_subprocess(cmd: list[str], timeout: int) -> bool:
        try:
            proc = subprocess.run(  # noqa: S603 — argv list
                cmd, capture_output=True, text=True,
                timeout=timeout, check=False,
            )
            return proc.returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            return False

    # -- audit unpacked -----------------------------------------------------

    def _audit_unpacked(self, root: Path, target: Target) -> list[Finding]:
        out: list[Finding] = []
        # Manifest audit (text XML from apktool).
        manifest = root / "AndroidManifest.xml"
        if manifest.exists():
            try:
                text = manifest.read_text(encoding="utf-8", errors="replace")
                out.extend(audit_manifest(text, target=target.path or "",
                                          engine="mobile"))
            except OSError:
                pass
        # Source audit via the static engine's builtin rules (no semgrep dep).
        try:
            from xuanjian.engines.static.builtin_rules import scan_tree
            src_dir = root / "sources" if (root / "sources").exists() else root
            out.extend(scan_tree(src_dir, engine_name="mobile"))
        except Exception:  # noqa: BLE001 — never let static import fail mobile
            pass
        return out


__all__ = ["MobileEngine"]
