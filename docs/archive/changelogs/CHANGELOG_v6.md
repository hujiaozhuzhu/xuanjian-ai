# fp_sentinel v6.0 — 审计能力增强版（基于<CLIENT> IDC/ISP 复盘）

发布日期：2026-10-16
依据：《玄鉴（fp_sentinel v3.1.0）使用过程与体验复盘》P0 项
回滚点：Git 标签 `pre-iterate-20261016-0115` + 文件快照 `xuanjian-ai-pre-iterate-20261016-0115.tar.gz`

## P0-1 JS 扫描超时 / 0 命中治理

- **语言别名归一化**（`scanners/manager.py::normalize_language`）：
  修复根因——旧实现 `--lang js` 落到 else 分支只选 Semgrep，内置 JSScanner
  从不执行，被误读为「扫描过、无问题」。现支持 js/ts/py/golang/jsp 等别名。
- **第三方库分流**（`scanners/vendor_detector.py`）：
  按路径 / 体积 / 压缩特征 / 版权头 / 库签名区分业务代码与库文件；
  库文件只走 SCA，不再用全量规则刷噪音（本目标 1034 → 42 条）。
- CLI `--lang` 帮助与别名提示；`scan` 打印覆盖率与未覆盖块。

## P0-2 登录口 auth-frontend 场景规则包

- 新增 `rules/js/auth_frontend_rules.py`（16 条规则，category=AUTH_FRONTEND）：
  - 注释代码审计：被注释的校验/提交逻辑、注释中的敏感端点与凭据；
  - 敏感端点提取（no-login/setpwd/reset/forcelogin 等）→ 黑盒验证矩阵输入；
  - 信任边界：隐藏域取值信任、纯客户端门禁、密钥回传（key-echo）；
  - 密码学误用：硬编码密钥（含注释行）、固定 IV、ECB、MD5 口令、Math.random 生成安全量；
  - DOM source→sink 轻量数据流、postMessage 未校验来源、第三方 baseUrl。
- 新增注释行密钥扫描 `_scan_comment_secrets`（旧实现主动跳过注释行导致漏报）。
- 规则命中注释行时标记 `metadata.in_comment`。

## P0-2b 前端 SCA（组件 → CVE → 可达性）

- 内置已知漏洞快照 `KNOWN_LIB_VULNS`：bootstrap/crypto-js/jquery/lodash/moment/axios/js-md5。
- 实锤命中：bootstrap@3.3.6 → CVE-2019-8331 / CVE-2018-14040。
- 版本未知但有已知 CVE 时输出 `ADVISORY-VERSION-UNKNOWN`，禁止把「无法确认」静默成「没问题」。
- `reachable` 依据业务文件是否引用库全局符号给出「业务调用面是否可达」。

## P0-3 24 项检查单强制门禁

- 新增 `execution/checklist.py`：24 项检查单（A 危险 sink / B 密码学 / C 认证授权 /
  D 信息泄露供应链 / E 流程证据）。
- 状态严格枚举：已查-存在（须附 evidence_ref）/ 已查-不存在 / 不适用-原因（须附 reason）。
- 新增 CLI：`fp-sentinel audit checklist-template`、`fp-sentinel audit checklist-check`；
  不合规 fail-closed（退出码 1），报告生成前置阻断。
- 技能包新增 `rules/08-audit-checklist.md`，路由表规则 1 加入门禁步骤。

## P0-4 0 命中免责块 + 未覆盖清单

- `JSScanner.last_coverage` → `ScannerManager.collect_coverage()` → 执行状态 `coverage` 字段。
- 零发现也强制输出未覆盖清单与免责声明，杜绝「工具说没问题」的误判。

## 顺手修复的既有误报

- `react.sec.eval-dynamic-exec` 正则 `\b(?:eval|Function)\s*\(` 在 IGNORECASE 下
  把 JS 关键字 `function (e)` 误判为 `Function(`，在本目标刷出 110 条 CRITICAL 误报。
  修复为 `\beval\s*\(|new\s+(?-i:Function)\s*\(`。
- React 规则增加内容门禁：仅对含 React/Angular 签名的文件应用框架规则。

## 报告结构约定：硬编码 / 弱加密必须前置（2026-10-16 用户约定）

用户约定（长期生效）：**所有硬编码和弱加密必须单独拿出来写，然后才是构造链。**

- 新增 `reporting/categorize.py`：确定性三分组，固定顺序
  ① 硬编码凭据 → ② 弱加密与弱散列 → ③ 构造链与其余漏洞。
  三节始终存在，空节显式写「本次未发现」，避免被当成漏查。
- 新增 CLI：`fp-sentinel audit group --results-file <results>.json`（`--json` 输出结构化分组）。
- 规则 ID 按**词边界**匹配，避免 `iv` 命中 `sens-it-ive` 这类子串误判。
- 技能包同步：`04-report-format.md` 章节顺序改为「硬编码 → 弱加密 → 构造链」并新增强制段；
  `01-routing-table.yaml` 规则 1 增加分组步骤；`08-audit-checklist.md` 增加对应义务。
- 测试：`TestReportCategorize` 22 项（含 `sensitive-endpoint` / `console-sensitive` 反例）。

本目标实测分组结果：

```
① 硬编码凭据      3 项  （key-echo × 3：publicKey/secretKey 回传）
② 弱加密与弱散列  3 项  （md5-password、js-md5 CWE-327、js.crypto.md5）
③ 构造链与其余   36 项
```

## 测试

- 新增 `tests/unit/test_v6_audit_capability.py`（62 项）。
- 回归：核心 + JS 相关 160 passed（3 项既有错误为缺失 `playground/js-vuln-app` fixture）。

## 已知遗留（未在本轮范围）

- `tests/unit/test_semgrep_scanner.py::test_java_default_rulesets_included`：
  对 `p/owasp-java` 的既有断言回归，非本轮引入。
- `fp_sentinel/enterprise_task/cli_commands.py:316` 既有语法错误，未修改。
- 动态审计（chrome-devtools-mcp 适配层）尚未落地，本轮只做静态侧与流程门禁。
