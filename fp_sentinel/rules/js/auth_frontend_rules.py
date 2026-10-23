"""登录口前端专用规则包（auth-frontend）。

来源：《玄鉴（fp_sentinel v3.1.0）使用过程与体验复盘》P0-2。
该复盘中最终 15 项发现里至少有 9 项是登录口高频、本应机械化命中：
- 硬编码 AES 默认密钥（出现在注释行）
- CryptoJS.mode.ECB / 固定 IV / 固定密钥
- hex_md5(口令) 无盐
- Math.random 生成标识
- 被注释掉的校验逻辑
- console 信息泄露
- 隐藏域取值信任
- 敏感端点（/password/update/no-login）线索
- 双登录路径不一致

本模块用「行内正则 + 注释感知」的方式补齐这些模式。设计原则：
1. 只读静态匹配，不做网络请求、不做动态解密；
2. 注释行同样纳入扫描（`scan_comments=True`），因为本次最严重的线索都在注释里；
3. 尽量给出「线索/待验证」语义，避免把静态命中直接当结论。
"""

from typing import List

from .rules import CustomRule

# 敏感端点关键词（reset/password/no-login/force/admin 等）
SENSITIVE_ENDPOINT_KEYWORDS = (
    "no-login", "nologin", "reset", "password", "passwd", "pwd",
    "force", "admin", "setpwd", "updatepwd", "chpwd", "forget",
    "register", "signup", "verify", "captcha", "smscode",
)


def _rule(**kwargs) -> CustomRule:
    """构造规则并支持 scan_comments 扩展字段（默认 False）。"""
    scan_comments = kwargs.pop("scan_comments", False)
    rule = CustomRule(**kwargs)
    rule.scan_comments = scan_comments  # type: ignore[attr-defined]
    return rule


# ── A. 注释代码审计（注释是登录口富矿） ──

# 强特征端点片段（必须出现在路径段起始，避免命中 "userPwdLoginBtn" 之类的选择器）
_ENDPOINT_CORE = (
    r"no-?login|setpwd|setpwdself|updatepwd|updatepwdself|resetpwd|resetpassword|"
    r"forcelogin|force-reset|reset|forget|register|signup"
)
# 通用端点关键词（路径段起始；含 login/password/admin 等）
_GENERIC_ENDPOINT_CORE = (
    _ENDPOINT_CORE + r"|login|signin|dologin|checkpwd|validatepwd|password|passwd|admin"
)
# 路径段边界：斜杠 + 关键词 + 分隔符（/ ? & 引号 空白 或串尾）
_ENDPOINT_TAIL = r"[/?&#\"'`\s]"

COMMENT_RULES = [
    _rule(
        rule_id="js.authfront.commented-validation",
        description="被注释掉的校验/提交逻辑：可能是历史绕过点或行为差异线索，须人工确认是否仍服务端生效",
        severity="MEDIUM",
        confidence=0.6,
        category="AUTH_FRONTEND",
        cwe="CWE-602",
        code_pattern=r"//.*\b(if\s*\(.{0,60}(return\s+false|alert|check|validate|verify)|return\s+false|preventDefault)\b",
        scan_comments=True,
    ),
    _rule(
        rule_id="js.authfront.commented-endpoint",
        description="注释中出现的敏感端点线索（no-login/setpwd/reset 等），需黑盒确认是否可未授权访问",
        severity="MEDIUM",
        confidence=0.6,
        category="AUTH_FRONTEND",
        cwe="CWE-1059",
        code_pattern=r"//[^\n]*?/(?:%s)%s" % (_ENDPOINT_CORE, _ENDPOINT_TAIL),
        scan_comments=True,
    ),
    _rule(
        rule_id="js.authfront.credentials-in-comment",
        description="注释中可能残留账号/口令/密钥等凭据线索，须确认是否仍在线有效",
        severity="MEDIUM",
        confidence=0.5,
        category="AUTH_FRONTEND",
        cwe="CWE-615",
        code_pattern=r"//[^\n]*\b(?:\d{3,}[^\n]{0,4}(?:admin|root|test)|(?:admin|root|test|demo)\s*[:/]\s*\S{3,})",
        scan_comments=True,
    ),
]

# ── B. 敏感端点提取（字符串，含未注释路径） ──

ENDPOINT_RULES = [
    _rule(
        rule_id="js.authfront.sensitive-endpoint",
        description="前端出现敏感接口路径（登录/改密/重置/强制），是黑盒验证矩阵的高价值输入",
        severity="LOW",
        confidence=0.55,
        category="AUTH_FRONTEND",
        cwe="CWE-1059",
        code_pattern=r"['\"`][^'\"`\s]*/(?:%s)%s" % (_GENERIC_ENDPOINT_CORE, _ENDPOINT_TAIL),
    ),
]

# ── C. 认证与授权信任边界 ──

AUTHZ_RULES = [
    _rule(
        rule_id="js.authfront.hidden-field-trust",
        description="安全决策疑似取自隐藏域/密钥类 DOM 取值（信任边界错误）：隐藏域与前端开关默认不可信",
        severity="HIGH",
        confidence=0.55,
        category="AUTH_FRONTEND",
        cwe="CWE-602",
        owasp="A01:2021",
        # FIX(v6.2): 原 pattern 是 `.val()` 后跟 `if(`/`==`，把
        # `$yhdm.val()==""` 这类**非空校验**也当成信任边界（第三轮 4/4 误报，
        # 其中 3 条 ew_login.js 为空值校验）。改为只认"安全相关命名字段"的取值：
        # 隐藏域里的公钥/模数/token/开关才构成信任边界，普通用户名输入框不算。
        # 空值判断本身不构成信任边界，故不再参与匹配。
        code_pattern=(
            r"['\"][^'\"]*"
            r"(?:pubexponent|pubmodules|publickey|pubkey|secretkey|aeskey|encryptkey|"
            r"token|nonce|salt|sign|isadmin|role|hiddenflag)"
            r"[^'\"]*['\"][^;\n]{0,30}\.val\(\)"
        ),
        # 不再用"空值校验"做白名单：pattern 已限定为安全命名字段，
        # 这类字段即使只做非空校验也仍是信任边界（如 pubexponent 被篡改）。
        # 误报的真正来源是普通输入框（$yhdm.val()），已由命名字段收窄排除。
        false_positive_indicators=[],
    ),
    _rule(
        rule_id="js.authfront.client-only-gate",
        description="纯客户端门禁：用 checkbox/disabled/style.display 决定是否放行，服务端可能未校验",
        severity="MEDIUM",
        confidence=0.5,
        category="AUTH_FRONTEND",
        cwe="CWE-602",
        # FIX(v6.1): 原 pattern 含 `display\s*[:=]\s*(?:none|block)`，会把 HTML 模板
        # 字符串里的 CSS（style="...display:block"）误报为客户端门禁（本轮 2/2 误报）。
        # 改为只认 JS 侧 .style.display 赋值。
        code_pattern=(
            r"(?:is_?checked|\.checked\b|\.style\.display\s*=\s*['\"]?(?:none|block)"
            r"|\.disabled\s*=\s*(?:true|false))"
        ),
    ),
    _rule(
        rule_id="js.authfront.key-echo",
        description="加密公钥/密钥疑似从服务端回传或取自 DOM，存在密钥可篡改/明文回传风险",
        severity="HIGH",
        # v6.2: 60 行人工复核 41/41 为真，置信度按证据上调（避免被 P0-C 上限压成 MEDIUM）
        confidence=0.7,
        category="AUTH_FRONTEND",
        cwe="CWE-321",
        code_pattern=r"(?:publicKey|pubKey|secretKey|aesKey|encryptKey)\s*[:=]\s*(?:[^;]{0,40})?(?:\.val\(\)|\.value|\.text\(\)|response|res\.|data\.)",
    ),
    _rule(
        rule_id="js.authfront.double-login-path",
        description="疑似多条登录/改密路径（前端存在多个登录或改密提交端点），需对照各路径安全控制是否一致",
        severity="LOW",
        confidence=0.5,
        category="AUTH_FRONTEND",
        cwe="CWE-1059",
        code_pattern=r"['\"`][^'\"`\s]*/(?:login|signin|dologin|deal_login|checkpwd|validatepwd)%s" % _ENDPOINT_TAIL,
    ),
]

# ── D. 密码学误用（登录口高频） ──

CRYPTO_RULES = [
    _rule(
        rule_id="js.authfront.hardcoded-crypto-key",
        description="字面量加密密钥（含注释行、含缺省兜底值）：固定对称密钥可被离线破解/复用",
        severity="HIGH",
        confidence=0.65,
        category="AUTH_FRONTEND",
        cwe="CWE-798",
        owasp="A02:2021",
        # FIX(v6.1): 原 pattern 只认 `key = "literal"` 直接赋值，漏掉真实形态
        # `var keyWord = keyWord || "<KEY-REDACTED>"`（注释行内的缺省兜底密钥）。
        # 现覆盖三种形态：直接赋值 / 自兜底 `k = k || "lit"` / 通用 `|| "lit"` 兜底。
        code_pattern=(
            r"(?:aes|des|rsa|sm[234]|encrypt|decrypt|cipher|secret)?[_-]?"
            r"(?:key|iv|secret|salt|passphrase|pwd)\w*\s*[:=]\s*"
            r"(?:[^;\n]{0,80}?\|\|\s*)?['\"][A-Za-z0-9+/=_.\-]{8,}['\"]"
        ),
        false_positive_indicators=[
            "placeholder", "yourkey", "your_key", "****", "example",
            "username", "onclick", "undefined", "null", "false", "true",
        ],
        scan_comments=True,
    ),
    _rule(
        rule_id="js.authfront.rsa-no-padding",
        description="疑似教科书式 RSA / 自研 BigInt 大数加密（无 OAEP 填充），确定性加密可被重放与选择明文攻击",
        severity="HIGH",
        # v6.2: 两轮复核均确认为真阳，置信度按证据上调
        confidence=0.7,
        category="AUTH_FRONTEND",
        cwe="CWE-780",
        owasp="A02:2021",
        code_pattern=(
            r"RSAUtils\s*\.\s*(?:encryptedString|decryptedString)"
            r"|barrett\s*\.\s*powMod"
            r"|RSAKey\s*\.\s*prototype\s*\.\s*(?:encrypt|decrypt)"
            r"|new\s+RSAKey\s*\("
        ),
        scan_comments=False,
    ),
    _rule(
        rule_id="js.authfront.literal-iv",
        description="固定字面量 IV，导致加密确定性（ECB 等价），相同明文产生相同密文",
        severity="MEDIUM",
        confidence=0.6,
        category="AUTH_FRONTEND",
        cwe="CWE-329",
        owasp="A02:2021",
        code_pattern=r"\biv\s*[:=]\s*['\"][A-Za-z0-9+/=_-]{8,}['\"]",
        scan_comments=True,
    ),
    _rule(
        rule_id="js.authfront.fixed-key-iv",
        description="加密使用了字面量密钥或固定 IV（硬编码密钥/固定 IV），口令可被离线破解或重放",
        severity="HIGH",
        confidence=0.6,
        category="AUTH_FRONTEND",
        cwe="CWE-798",
        owasp="A02:2021",
        code_pattern=(
            r"(?:CryptoJS\.AES\.(?:encrypt|decrypt)|AES\.(?:encrypt|decrypt)|\.encrypt\(|\.decrypt\()"
            r"[^;]{0,120}?(?:['\"][A-Za-z0-9+/=_-]{8,}['\"]|iv\s*:\s*(?:['\"]|CryptoJS\.enc\.Hex\.parse\s*\(\s*['\"]))"
        ),
    ),
    _rule(
        rule_id="js.authfront.md5-password",
        description="口令疑似用 MD5/SHA1 处理（无盐），可彩虹表破解",
        severity="HIGH",
        # v6.2: 两轮复核均确认为真阳，置信度按证据上调
        confidence=0.7,
        category="AUTH_FRONTEND",
        cwe="CWE-916",
        owasp="A02:2021",
        code_pattern=r"(?:hex_md5|CryptoJS\.MD5|MD5)\s*\([^;\n]{0,120}?(?:pwd|psw|pass|password)",
        scan_comments=True,
    ),
    _rule(
        rule_id="js.authfront.math-random-token",
        description="用 Math.random() 生成 identifier/token/密钥等安全量，可预测",
        severity="MEDIUM",
        confidence=0.6,
        category="AUTH_FRONTEND",
        cwe="CWE-338",
        # FIX(v6.1): 原 pattern 要求 token/id/uuid 关键字同行且只有向右 60 字符，
        # 漏掉 `s[i] = hexDigits.substr(Math.floor(Math.random() * 0x10), 1)` 这种
        # 「逐位生成标识」形态（uuid 左值在别处）。现补 substr/charAt/toString 生成形态。
        code_pattern=(
            r"(?:substr|charAt|slice|toString)\s*\([^);\n]{0,60}Math\.random\(\)"
            r"|Math\.random\(\)[^;]{0,60}(?:substr|charAt|toString|token|nonce|salt|uuid|guid|sign|rand|key)"
        ),
        scan_comments=True,
    ),
]

# ── E. DOM source→sink 轻量数据流（jQuery 输入框取值 → 危险 sink） ──

TAINT_RULES = [
    _rule(
        rule_id="js.authfront.dom-taint-sink",
        description="疑似 DOM 型 XSS 数据流：jQuery 输入框取值(.val())流向 html/append/after/location/eval 等 sink",
        severity="HIGH",
        # v6.2: 人工已确认 publicLogin.js:93/106 为可利用链，置信度上调
        confidence=0.65,
        category="AUTH_FRONTEND",
        cwe="CWE-79",
        owasp="A03:2021",
        # FIX(v6.1): 原 sink→source 窗口仅 80 字符，漏掉中文模板串（约 97 字符）的
        # 真实可利用链 `$('#err').after('<p ...>'+$("#txtUserName").val()+'</a>')`。
        # 窗口放宽到 200 并允许同语句跨字符；两向均保留。
        code_pattern=(
            r"\.val\(\)[^;]{0,200}?(?:\.(?:html|append|after|before|prepend|replaceWith)\s*\(|location\.(?:href|assign|replace)|\.innerHTML\s*=|eval\s*\(|document\.write\s*\()"
            r"|(?:\.(?:html|append|after|before|prepend|replaceWith)\s*\(|location\.(?:href|assign|replace)\s*=?|eval\s*\(|document\.write\s*\()[^;]{0,200}?\.val\(\)"
        ),
    ),
    _rule(
        rule_id="js.authfront.postmessage-nocheck",
        description="postMessage 监听疑似未校验 origin，可被任意页面注入指令",
        severity="MEDIUM",
        confidence=0.5,
        category="AUTH_FRONTEND",
        cwe="CWE-346",
        code_pattern=r"addEventListener\s*\(\s*['\"]message['\"]",
        false_positive_indicators=["origin", "event.origin", "e.origin"],
    ),
    _rule(
        rule_id="js.authfront.thirdparty-baseurl",
        description="硬编码的第三方服务地址 / 默认 baseUrl，需确认供应链可信度、SRI 与 CSP 有效性",
        severity="LOW",
        confidence=0.5,
        category="AUTH_FRONTEND",
        cwe="CWE-1104",
        # FIX(v6.1): 原 pattern 是固定域名枚举（cdn/unpkg/jsdelivr…），漏掉目标实际
        # 使用的 `baseUrl:"https://captcha.anji-plus.com/captcha-api"`。改为
        # 「配置型字段名 + 硬编码公网 http(s) 地址」的模式匹配，排除本地/内网。
        code_pattern=(
            r"(?:baseUrl|baseURL|base_url|apiUrl|apiURL|apiBase|serverUrl|serviceUrl|"
            r"captchaUrl|host|domain|endpoint)\s*[:=]\s*['\"]https?://"
            r"(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]))[^'\"]+['\"]"
        ),
        false_positive_indicators=["example.com", "your-domain", "placeholder"],
    ),
]

# ── G. 凭据落盘与编码伪造保护（v6.2，对照 24 项检查单 C6/B2 转化） ──
#
# 来源：第三轮实战复盘 P1-A —— 检查单第 18 条「记住我、cookie 令牌」与
# 第 9/10 条「弱实现」都覆盖了这两个问题，但规则层一直没有实现，
# 导致人工定稿报告里的口令写 Cookie、Base64 口令两项机检全部漏报。

CREDENTIAL_STORAGE_RULES = [
    _rule(
        rule_id="js.authfront.credential-in-cookie",
        description="凭据（口令/账号/token 类字段）写入 Cookie：Cookie 可被本地读取与复制，等同明文留存凭据",
        severity="HIGH",
        confidence=0.7,
        category="AUTH_FRONTEND",
        cwe="CWE-522",
        owasp="A02:2021",
        # `$.cookie('ck_pw', mm, {expires:7})`：字段名命中凭据语义即算，
        # 不要求值本身是字面量（值往往是变量）。
        # FIX(v6.2): ① 必须要求"写入"形态（名字后跟逗号）——旧 pattern 把
        # `$.cookie('ck_remember')` 这类**读取**也报成凭据落盘（本轮 4 条误报）；
        # ② 排除 `$.cookie('x', null)` 的清除动作；③ jzmm 只是"记住密码"开关，
        # 不是凭据，故移出关键字表。
        code_pattern=(
            r"\$\.[\w.]*cookie\s*\(\s*['\"][^'\"]*"
            r"(?:pass|pwd|dlmm|token|secret|credential|auth|sessid)"
            r"[^'\"]*['\"]\s*,(?!\s*null)"
        ),
        false_positive_indicators=["example", "placeholder"],
    ),
    _rule(
        rule_id="js.authfront.credential-in-storage",
        description="凭据（口令/token 类字段）写入 localStorage/sessionStorage：可被脚本与本地读取",
        severity="HIGH",
        confidence=0.7,
        category="AUTH_FRONTEND",
        cwe="CWE-522",
        owasp="A02:2021",
        code_pattern=(
            r"(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\"][^'\"]*"
            r"(?:pass|pwd|token|secret|credential|auth|jwt|sessid)"
            r"[^'\"]*['\"]"
        ),
    ),
    _rule(
        rule_id="js.authfront.base64-password",
        description="用 Base64/编码处理后传输口令：编码不是保护，等同明文（可逆）",
        severity="HIGH",
        confidence=0.65,
        category="AUTH_FRONTEND",
        cwe="CWE-522",
        owasp="A02:2021",
        # index.html:206 `mmVal = $ismd5 ? mmVal : base64encode(mmVal);`
        code_pattern=(
            r"(?:base64encode|base64Encode|btoa|Base64\.encode|encodeBase64)\s*\("
            r"[^)\n]{0,60}(?:pwd|pass|mmval|password|dlmm|\bmm\b)"
        ),
        scan_comments=False,
    ),
]


# ── H. 遗留/不安全运行时（老 IE 栈） ──

LEGACY_RUNTIME_RULES = [
    _rule(
        rule_id="js.legacy.activex",
        description="使用 ActiveXObject / Flash / FSO 等遗留 IE 组件：依赖已停止支持的技术栈，且可用于本地文件与命令操作",
        severity="MEDIUM",
        confidence=0.6,
        category="AUTH_FRONTEND",
        cwe="CWE-1104",
        code_pattern=(
            r"new\s+ActiveXObject\s*\("
            r"|ShockwaveFlash(?:\.ShockwaveFlash)?"
            r"|Scripting\.FileSystemObject"
            r"|WScript\.Shell"
        ),
        scan_comments=False,
    ),
]


# ── F. 信息泄露（登录口 console/注释） ──

INFOLEAK_RULES = [
    _rule(
        rule_id="js.authfront.console-sensitive",
        description="console 输出疑似开关/密钥/标识等敏感信息",
        severity="LOW",
        confidence=0.5,
        category="AUTH_FRONTEND",
        cwe="CWE-532",
        code_pattern=r"console\.(?:log|debug|info|warn|error)\s*\([^)]{0,120}(?:pwd|pass|key|secret|sign|token|switch|debug)",
        scan_comments=False,
    ),
]


AUTH_FRONTEND_RULES: List[CustomRule] = (
    COMMENT_RULES
    + ENDPOINT_RULES
    + AUTHZ_RULES
    + CRYPTO_RULES
    + TAINT_RULES
    + CREDENTIAL_STORAGE_RULES
    + LEGACY_RUNTIME_RULES
    + INFOLEAK_RULES
)

# 规则索引：rule_id -> category，便于覆盖率统计与自查
AUTH_FRONTEND_RULE_INDEX = {r.rule_id: r.category for r in AUTH_FRONTEND_RULES}


def get_auth_frontend_rules() -> List[CustomRule]:
    """返回登录口规则包（副本安全，供扫描器调用）。"""
    return list(AUTH_FRONTEND_RULES)
