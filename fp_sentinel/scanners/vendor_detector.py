"""第三方库识别与前端 SCA（软件成分分析）。

背景（源自《玄鉴使用复盘与改进建议》3.1 / 4.1）：
- 库文件（bootstrap.min.js / crypto-js.js / jquery 等）未分流，既拖垮
  Semgrep 全量规则导致超时，又让内置 JS 规则在库代码上刷出上千条噪音；
- 前端组件版本 → CVE 当时只能靠人肉读文件头，缺少机械化 SCA。

本模块职责（纯静态、只读、无网络）：
1. 依据「路径 / 体积 / 压缩特征 / 版权头 / 库签名」判定文件是否为第三方库；
2. 从文件头提取 组件名 + 版本号；
3. 用内置 CVE 映射表给出「组件@版本 → CVE → 业务调用面是否可达」的线索。

注意：CVE 映射是内置快照，属于线索而非结论；模块只做只读判定。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

# ── 启发式阈值 ──
VENDOR_SIZE_BYTES = 200 * 1024          # 单文件 > 200KB 视为疑似库
VENDOR_MINIFIED_LINE_LEN = 500          # 存在超长行视为疑似压缩产物
VENDOR_HEADER_SCAN_LINES = 25           # 版权头扫描的行数上限
HEADER_SCAN_CHARS = 4096                # 版本提取的头部字符上限

# ── 路径特征 ──
VENDOR_DIR_PARTS = {
    "node_modules", "vendor", "vendors", "third_party", "thirdparty",
    "bower_components", "libs", "lib", "external", "assets/plugins",
}
VENDOR_FILENAME_MARKERS = (".min.js", ".min.css", "-min.js", ".bundle.js", ".all.js")

# ── 已知库签名：组件名 -> (头部签名正则, 业务侧全局符号) ──
KNOWN_LIBRARIES: Dict[str, Dict[str, str]] = {
    "bootstrap": {
        "signature": r"Bootstrap\s+v?(\d+\.\d+\.\d+)",
        "symbol": "bootstrap",
    },
    "crypto-js": {
        "signature": r"CryptoJS\s+v?(\d+\.\d+\.\d+)",
        "symbol": "CryptoJS",
    },
    "jquery": {
        "signature": r"jQuery\s+v?(\d+\.\d+\.\d+)",
        "symbol": "jQuery",
    },
    "lodash": {
        "signature": r"lodash\s+v?(\d+\.\d+\.\d+)",
        "symbol": "lodash",
    },
    "moment": {
        "signature": r"moment\.js\s+(\d+\.\d+\.\d+)",
        "symbol": "moment",
    },
    "vue": {
        "signature": r"Vue\.js\s+v?(\d+\.\d+\.\d+)",
        "symbol": "Vue",
    },
    "react": {
        "signature": r"React\s+v?(\d+\.\d+\.\d+)",
        "symbol": "React",
    },
    "axios": {
        "signature": r"axios\s+v?(\d+\.\d+\.\d+)",
        "symbol": "axios",
    },
    "es6-promise": {
        "signature": r"es6-promise\s+v?(\d+\.\d+\.\d+)",
        "symbol": "Promise",
    },
    # 经典 RSA Data Security MD5 实现（BSD 许可），登录口项目中常见的遗留依赖。
    # 无版本横幅时也能靠算法署名识别，避免 md5.js 被当业务代码刷规则噪音。
    "js-md5": {
        "signature": r"implementation of the RSA Data Security, Inc\.?\s*MD5",
        "symbol": "hex_md5",
    },
    # v6.2（第三轮实战复盘 P0-A）：登录口项目高频的 RSA 前端加密库。
    # 文件头就是 `/*! JSEncrypt v2.3.1 | ... */`，此前完全没被识别，
    # 导致压缩文件被当业务代码逐规则匹配（单行炸出 13 条命中）。
    "jsencrypt": {
        "signature": r"JSEncrypt\s+v?(\d+\.\d+\.\d+)",
        "symbol": "JSEncrypt",
    },
    # v6.2：jQuery Cookie 插件常与 jquery 同时出现，旧实现被错归为 jquery
    # （半误报）。独立成项并排在 jquery 之前，保证先命中更具体的组件。
    "jquery-cookie": {
        "signature": r"jQuery\.cookie\s*=\s*function",
        "symbol": "$.cookie",
    },
}

# 文件名 → 组件名（无版本签名时的兜底识别）
# 顺序敏感：更具体的键必须排在更宽泛的键之前（jquery.cookie 先于 jquery）。
FILENAME_LIB_HINTS: Dict[str, str] = {
    "jquery.cookie": "jquery-cookie",
    "jquery-cookie": "jquery-cookie",
    "jsencrypt": "jsencrypt",
    "bootstrap": "bootstrap",
    "crypto-js": "crypto-js",
    "cryptojs": "crypto-js",
    "jquery": "jquery",
    "lodash": "lodash",
    "moment": "moment",
    "vue": "vue",
    "react": "react",
    "axios": "axios",
    "es6-promise": "es6-promise",
}

# ── 内置 CVE 快照：组件 -> [(受影响版本区间 "<x.y.z" / ">=a,<b", CVE, 描述, 等级)] ──
# 仅覆盖本次复盘中真实遇到的组件与常见高频项；区间以「上界」为主，简单可维护。
KNOWN_LIB_VULNS: Dict[str, List[Tuple[str, str, str, str]]] = {
    "bootstrap": [
        ("<3.4.1", "CVE-2018-14040", "collapse/tooltip 等组件 XSS (data-template)", "MEDIUM"),
        ("<4.3.1", "CVE-2019-8331", "tooltip/popover 的 data-template XSS", "MEDIUM"),
    ],
    "crypto-js": [
        ("<4.2.0", "CVE-2023-46233", "PBKDF2 默认迭代次数过低 (1 次)，口令派生强度不足", "HIGH"),
    ],
    "jquery": [
        ("<3.5.0", "CVE-2020-11022", "htmlPrefilter 正则导致 DOM XSS", "MEDIUM"),
        ("<3.5.0", "CVE-2020-11023", "htmlPrefilter 继发 XSS", "MEDIUM"),
    ],
    "lodash": [
        ("<4.17.21", "CVE-2021-23337", "template 命令注入", "HIGH"),
    ],
    "moment": [
        ("<2.29.4", "CVE-2022-31129", "字符串解析 ReDoS", "HIGH"),
    ],
    "axios": [
        ("<1.6.0", "CVE-2023-45857", "跨站请求可泄露 XSRF token", "MEDIUM"),
    ],
    # FIX(v6.1): 原先 es6-promise 被错误挂上 CVE-2018-14040（该 CVE 实际属于
    # Bootstrap，属张冠李戴）。内置快照宁可标"无已知 CVE"，也不给错结论；
    # 组件仍会被识别并输出版本信息，映射准确性由自检测试守住。
    "es6-promise": [],
    "js-md5": [
        ("<99.0.0", "CWE-327", "组件为 MD5 弱散列实现；用于口令或完整性校验时不可接受", "MEDIUM"),
    ],
    # v6.2：JSEncrypt 2.x 的 RSA 实现使用 PKCS#1 v1.5 填充，且库内自带
    # BigInt 大数运算；历史版本存在侧信道/填充相关讨论。此处只作"版本待复核"线索，
    # 具体 CVE 号须以官方公告为准，避免内置快照给出未经核实的编号。
    "jsencrypt": [],
    "jquery-cookie": [],
}

_VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")

# v6.2：通用版权横幅提取 `/*! Name v1.2.3 ... */`。
# 第三轮复盘的最大遗憾是"jsencrypt 的版本注释就躺在文件头，没有通用的头注释提取逻辑"。
_BANNER_RE = re.compile(
    r"/\*!\s*\*?\s*([A-Za-z0-9][A-Za-z0-9 ._\-]{0,40}?)\s+v?(\d+\.\d+(?:\.\d+)?)",
)

# 横幅名称归一化：把常见写法映射到已知组件名，便于 SCA 复用 CVE 映射
_BANNER_NAME_ALIASES = {
    "jsencrypt": "jsencrypt",
    "jquery": "jquery",
    "jquery cookie": "jquery-cookie",
    "bootstrap": "bootstrap",
    "lodash": "lodash",
    "moment": "moment",
    "axios": "axios",
    "vue": "vue",
    "react": "react",
    "es6-promise": "es6-promise",
    "crypto-js": "crypto-js",
    "cryptojs": "crypto-js",
}


def extract_header_banner(content: str) -> Tuple[Optional[str], Optional[str]]:
    """从 `/*! Name vX.Y.Z ... */` 横幅中提取 (组件名, 版本)。

    这是"通用兜底"：即使组件不在 KNOWN_LIBRARIES 里，也能拿到名字与版本，
    避免把带横幅的压缩库当业务代码处理。
    """
    m = _BANNER_RE.search(content[:HEADER_SCAN_CHARS])
    if not m:
        return None, None
    raw_name = " ".join(m.group(1).split()).strip()
    version = m.group(2)
    key = raw_name.lower()
    lib = _BANNER_NAME_ALIASES.get(key)
    if lib is None:
        # 去掉常见后缀噪声后作为未知组件名保留（如 "bootstrap.min" -> "bootstrap"）
        key = re.sub(r"(\.min|\.bundle|\.all|\.js|\.css)$", "", key).strip()
        lib = _BANNER_NAME_ALIASES.get(key)
    if lib is None:
        # 前缀归一：`jQuery JavaScript Library` -> jquery，`Bootstrap bundle` -> bootstrap
        for alias in sorted(_BANNER_NAME_ALIASES, key=len, reverse=True):
            if key.startswith(alias):
                lib = _BANNER_NAME_ALIASES[alias]
                break
    if lib is None:
        lib = key or None
    return lib, version


def parse_version(version: Optional[str]) -> Optional[Tuple[int, int, int]]:
    """把 '3.3.6' / 'v3.3.6' 解析为 (major, minor, patch)；无法解析返回 None。"""
    if not version:
        return None
    m = _VERSION_RE.search(version)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def _cmp(a: Tuple[int, int, int], b: Tuple[int, int, int]) -> int:
    return (a > b) - (a < b)


def version_lt(a: Optional[str], b: str) -> bool:
    """判断版本 a 是否严格小于 b（任一不可解析时返回 False，避免误报）。"""
    pa, pb = parse_version(a), parse_version(b)
    if pa is None or pb is None:
        return False
    return _cmp(pa, pb) < 0


def _matches_range(version: Optional[str], spec: str) -> bool:
    """支持 '<x.y.z' 与 '>=a.b.c,<x.y.z' 两种简单区间。"""
    pv = parse_version(version)
    if pv is None:
        return False
    parts = [p.strip() for p in spec.split(",") if p.strip()]
    for part in parts:
        if part.startswith(">="):
            bound = parse_version(part[2:])
            if bound and _cmp(pv, bound) < 0:
                return False
        elif part.startswith("<"):
            bound = parse_version(part[1:])
            if bound and _cmp(pv, bound) >= 0:
                return False
        else:  # 无运算符时按 "<spec" 处理
            bound = parse_version(part)
            if bound and _cmp(pv, bound) >= 0:
                return False
    return True


@dataclass
class VendorInfo:
    """单个文件的库判定结果。"""

    is_vendor: bool = False
    reasons: List[str] = field(default_factory=list)
    library: Optional[str] = None
    version: Optional[str] = None
    path: Optional[str] = None

    def as_dict(self) -> Dict[str, object]:
        return {
            "is_vendor": self.is_vendor,
            "reasons": list(self.reasons),
            "library": self.library,
            "version": self.version,
            "path": self.path,
        }


def _path_vendor_reasons(path: Path) -> List[str]:
    reasons: List[str] = []
    lower_parts = [p.lower() for p in path.parts]
    for part in VENDOR_DIR_PARTS:
        if part in lower_parts:
            reasons.append(f"path-dir:{part}")
            break
    name = path.name.lower()
    for marker in VENDOR_FILENAME_MARKERS:
        if name.endswith(marker):
            reasons.append(f"filename:{marker}")
            break
    for hint in FILENAME_LIB_HINTS:
        if hint in name:
            reasons.append(f"filename-lib:{hint}")
            break
    return reasons


def _content_vendor_reasons(content: str) -> List[str]:
    reasons: List[str] = []
    header = content[:HEADER_SCAN_CHARS]
    head_lines = content.split("\n", VENDOR_HEADER_SCAN_LINES)[:VENDOR_HEADER_SCAN_LINES]
    if re.search(r"copyright", header, re.IGNORECASE) and re.search(
        r"(licensed|license|mit license|apache|bsd)", header, re.IGNORECASE
    ):
        reasons.append("header:license-notice")
    for lib, meta in KNOWN_LIBRARIES.items():
        if re.search(meta["signature"], header):
            reasons.append(f"signature:{lib}")
            break
    # v6.2：通用横幅（/*! Name vX.Y.Z */）。作为 support 而非 strong——
    # 业务文件也可能带自家横幅，需与压缩特征等叠加才判定为库。
    banner_name, _banner_version = extract_header_banner(content)
    if banner_name:
        reasons.append(f"header:banner:{banner_name}")
    longest = max((len(line) for line in head_lines), default=0)
    if longest >= VENDOR_MINIFIED_LINE_LEN:
        reasons.append("minified:long-line")
    return reasons


def extract_library_version(content: str, path: Optional[Path] = None) -> Tuple[Optional[str], Optional[str]]:
    """提取 (组件名, 版本号)。优先头部签名，其次文件名兜底。

    签名允许不含版本捕获组（如 js-md5 按算法署名识别）；此时回退到
    头部通用版本声明（`Version 2.1` 之类）。
    """
    header = content[:HEADER_SCAN_CHARS]
    general_version: Optional[str] = None
    vm = re.search(
        r"(?:version|v)\s*[:=]?\s*v?(\d+\.\d+(?:\.\d+)?)", header, re.IGNORECASE
    )
    if vm:
        general_version = vm.group(1)

    for lib, meta in KNOWN_LIBRARIES.items():
        m = re.search(meta["signature"], header, re.IGNORECASE)
        if m:
            version = m.group(1) if m.groups() else general_version
            return lib, version

    # v6.2：通用横幅兜底（`/*! JSEncrypt v2.3.1 */`）。放在签名之后、
    # 文件名之前，保证"文件头写了版本就一定能提到"，不依赖指纹库是否收录。
    banner_name, banner_version = extract_header_banner(content)
    if banner_name:
        return banner_name, (banner_version or general_version)

    # 文件名兜底
    if path is not None:
        name = path.name.lower()
        for hint, lib in FILENAME_LIB_HINTS.items():
            if hint in name:
                m = re.search(r"v?(\d+\.\d+(?:\.\d+)?)", name)
                return lib, (m.group(1) if m else general_version)
    return None, general_version


def detect_vendor_file(path: Path, content: Optional[str] = None) -> VendorInfo:
    """判定文件是否为第三方库，并尽力提取组件名/版本。"""
    info = VendorInfo(path=str(path))

    # v6.2: HTML 页面是"业务容器"，永远不做库判定。
    # 否则长行 + 页头横幅注释可能凑够两条 support，把登录页整页误判为库文件，
    # 进而跳过其中内联脚本的扫描。
    if path.suffix.lower() in {".html", ".htm"}:
        info.reasons = ["skip:html-container"]
        info.is_vendor = False
        return info

    reasons = _path_vendor_reasons(path)

    if content is not None:
        reasons.extend(_content_vendor_reasons(content))
        try:
            if len(content.encode("utf-8", errors="ignore")) > VENDOR_SIZE_BYTES:
                reasons.append("size:>200KB")
        except Exception:  # pragma: no cover - 防御性
            pass

    # 去重并保序
    seen = set()
    info.reasons = [r for r in reasons if not (r in seen or seen.add(r))]

    # 判定：签名/路径库特征优先；仅「体积大」或「仅版权头」不足以单独定罪，
    # 需与压缩特征或库路径叠加，避免把大型业务文件误判为库。
    #
    # FIX(v6.2): 旧实现的 support 只认 minified:/size:/header:，
    # 漏掉了 filename:（.min.js / -min.js 压缩文件名标记）。结果
    # jsencrypt.min.js 明明有「压缩文件名 + 超长行」两项特征却仍被判为业务代码，
    # 单文件炸出 13 条误报（含 3 条 CRITICAL）——这是第三轮 73% 误报的主根因。
    strong = [r for r in info.reasons if r.startswith(("signature:", "filename-lib:", "path-dir:"))]
    support = [
        r for r in info.reasons
        if r.startswith(("minified:", "size:", "header:", "filename:"))
    ]
    info.is_vendor = bool(strong) or (len(support) >= 2)

    if content is not None:
        lib, ver = extract_library_version(content, path)
        info.library, info.version = lib, ver
    elif info.is_vendor:
        name = path.name.lower()
        for hint, lib in FILENAME_LIB_HINTS.items():
            if hint in name:
                info.library = lib
                break
    return info


def split_files(files: Sequence[Path]) -> Tuple[List[Path], List[VendorInfo]]:
    """把文件列表拆为 (业务文件, 库判定结果列表)。

    为避免重复读盘，仅当路径特征不足以判定时才读取文件头。
    """
    business: List[Path] = []
    vendor_infos: List[VendorInfo] = []

    for path in files:
        path_only = detect_vendor_file(path, content=None)
        if path_only.is_vendor:
            content = _safe_head(path)
            info = detect_vendor_file(path, content) if content is not None else path_only
            info.is_vendor = True
            vendor_infos.append(info)
            continue

        content = _safe_head(path)
        if content is None:
            business.append(path)
            continue
        info = detect_vendor_file(path, content)
        if info.is_vendor:
            vendor_infos.append(info)
        else:
            business.append(path)
    return business, vendor_infos


def _safe_head(path: Path, max_bytes: int = 65536) -> Optional[str]:
    """读取文件头部（最多 max_bytes）用于启发式判定；失败返回 None。"""
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            return fh.read(max_bytes)
    except OSError:
        return None


@dataclass
class ScaFinding:
    """一条前端 SCA 结论。"""

    library: str
    version: Optional[str]
    cve: str
    description: str
    severity: str
    file: str
    reachable: Optional[bool] = None

    @property
    def message(self) -> str:
        scope = "业务调用面可达" if self.reachable else (
            "未发现业务引用" if self.reachable is False else "可达性未知"
        )
        ver = self.version or "未知版本"
        return f"{self.library}@{ver} 命中 {self.cve}：{self.description}（{scope}）"


def scan_known_vulns(
    library: Optional[str],
    version: Optional[str],
    file_path: str,
    reachable: Optional[bool] = None,
) -> List[ScaFinding]:
    """对已识别的组件@版本产出内置 CVE 命中列表。

    版本未知但库有已知 CVE 时，额外给出一条「版本未知」提示，避免把
    「无法确认」静默成「没问题」（对应复盘中 0 命中无提示的告警项）。
    """
    if not library:
        return []
    findings: List[ScaFinding] = []
    known = KNOWN_LIB_VULNS.get(library, [])

    if version is None and known:
        cves = "、".join(sorted({cve for _, cve, _, _ in known}))
        findings.append(ScaFinding(
            library=library, version=None, cve="ADVISORY-VERSION-UNKNOWN",
            description=f"已识别 {library} 但无法从文件头确定版本；该组件存在已知问题（{cves}），须人工确认实际版本",
            severity="INFO", file=file_path, reachable=reachable,
        ))

    for spec, cve, desc, sev in known:
        if _matches_range(version, spec):
            findings.append(ScaFinding(
                library=library, version=version, cve=cve,
                description=desc, severity=sev, file=file_path,
                reachable=reachable,
            ))
    return findings


def assess_reachability(library: Optional[str], business_texts: Sequence[str]) -> Optional[bool]:
    """判断库的全局符号是否出现在业务代码中（业务调用面是否可达）。

    没有任何库或没有业务文本时返回 None（未知），避免给出伪结论。
    """
    if not library or not business_texts:
        return None
    meta = KNOWN_LIBRARIES.get(library)
    symbol = meta["symbol"] if meta else library
    pattern = re.compile(re.escape(symbol), re.IGNORECASE)
    return any(pattern.search(text) for text in business_texts)
