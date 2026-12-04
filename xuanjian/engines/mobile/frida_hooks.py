"""xuanjian.engines.mobile.frida_hooks — Frida hook script template generators.

Each generator is a pure-string Python function returning a self-documenting
Frida JS snippet. Output is a template only — never auto-injected. Scripts
target generic codename packages (``com.example.app``).

The templates cover the three most common mobile-engagement bypasses:
- SSL pinning bypass (OkHttp / TrustKit / native)
- root detection bypass (common Java roots)
- debugger detection bypass (android.os.Debug.attachAsyncResult etc.)
"""
from __future__ import annotations

_DEFAULT_PKG = "com.example.app"


def ssl_pinning_bypass(pkg: str = _DEFAULT_PKG) -> str:
    return f"""// Frida: SSL pinning bypass — generic OkHttp / TrustKit / Conscrypt
// Target package (codename): {pkg}
// Honest label: SIMULATED — install on authorized test device only.

Java.perform(function () {{
  console.log("[*] SSL pinning bypass for {pkg}");

  // 1) OkHttp CertificatePinner
  try {{
    var Pinner = Java.use("okhttp3.CertificatePinner");
    Pinner.check.overload("java.lang.String", "java.util.List").implementation =
      function (host, peerCerts) {{
        console.log("[+] OkHttp pin skipped for " + host);
        return;
      }};
  }} catch (e) {{ console.log("[!] OkHttp not present: " + e); }}

  // 2) TrustKit
  try {{
    var TrustKit = Java.use("com.datatheorem.android.trustkit.pinning.OkHostnameVerifier");
    TrustKit.verify.overload("java.lang.String", "javax.net.ssl.SSLSession")
      .implementation = function (host, sess) {{ return true; }};
  }} catch (e) {{ /* TrustKit absent */ }}

  // 3) Conscrypt / X509TrustManager
  try {{
    var TM = Java.use("javax.net.ssl.X509TrustManager");
    // No-op: subclasses cannot be hooked generically; left for manual tweak.
  }} catch (e) {{ /* */ }}
}});
"""


def root_detect_bypass(pkg: str = _DEFAULT_PKG) -> str:
    return f"""// Frida: root-detection bypass — common heuristics
// Target package (codename): {pkg}

Java.perform(function () {{
  console.log("[*] Root-detect bypass for {pkg}");

  var Roots = Java.use("com.example.RootDetector");  // placeholder class
  try {{
    Roots.isRooted.implementation = function () {{
      console.log("[+] isRooted() → false");
      return false;
    }};
  }} catch (e) {{
    console.log("[!] RootDetector class absent: " + e);
  }}

  // Generic: spoof Build.TAGS / su path checks
  var Build = Java.use("android.os.Build");
  try {{
    Build.TAGS.value = "release-keys";
  }} catch (e) {{ /* */ }}

  var File = Java.use("java.io.File");
  try {{
    File.exists.implementation = function () {{
      var p = this.getAbsolutePath();
      if (p.indexOf("su") !== -1) return false;
      return this.exists();
    }};
  }} catch (e) {{ /* */ }}
}});
"""


def debugger_bypass(pkg: str = _DEFAULT_PKG) -> str:
    return f"""// Frida: anti-debug bypass
// Target package (codename): {pkg}

Java.perform(function () {{
  console.log("[*] Anti-debug bypass for {pkg}");

  var Debug = Java.use("android.os.Debug");
  try {{
    Debug.isDebuggerConnected.implementation = function () {{
      console.log("[+] isDebuggerConnected() → false");
      return false;
    }};
  }} catch (e) {{ /* */ }}

  var System = Java.use("java.lang.System");
  try {{
    System.getProperty.overload("java.lang.String").implementation =
      function (key) {{
        if (key === "ro.debuggable") return "0";
        return this.getProperty(key);
      }};
  }} catch (e) {{ /* */ }}
}});
"""


# Registry of hook templates.
HOOK_TEMPLATES: dict[str, callable] = {  # type: ignore[type-arg]
    "ssl_pin": ssl_pinning_bypass,
    "root": root_detect_bypass,
    "debugger": debugger_bypass,
}


def list_kinds() -> list[str]:
    return list(HOOK_TEMPLATES)


def render(kind: str, pkg: str = _DEFAULT_PKG) -> str | None:
    fn = HOOK_TEMPLATES.get(kind)
    if fn is None:
        return None
    try:
        return fn(pkg=pkg)
    except TypeError:
        return fn()


def render_all(pkg: str = _DEFAULT_PKG) -> dict[str, str]:
    out: dict[str, str] = {}
    for kind, fn in HOOK_TEMPLATES.items():
        try:
            out[kind] = fn(pkg=pkg)
        except TypeError:
            out[kind] = fn()
    return out


__all__ = ["HOOK_TEMPLATES", "list_kinds", "render", "render_all"]
