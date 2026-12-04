# fp_sentinel v6.1.0 — 第二轮复测整改版

发布日期：2026-10-16
依据：《玄鉴 v6.0 第二轮复测复盘》（`D:/<CLIENT>/渗透/target-idc/玄鉴v6第二轮复测复盘.md`）
回滚点：Git 标签 `pre-iterate-r2-20261016-0210` + 源码快照 `xuanjian-ai-src-pre-r2-20261016-0210.tar.gz`

一句话：**把"按复盘文字加规则"改成"拿真实靶场做回归"**——先把靶场固化成回归集，
再修漏报、清误报、补工程。

---

## P0-A 硬编码密钥缺省兜底 + ECB（第二轮头号打脸项）

> 复测原文：第一轮点名漏掉的 `ase.js:7 // var keyWord = keyWord || "<KEY-REDACTED>"`，
> v6 为它专门写了 CHANGELOG，复测仍然漏报；宣称的 ECB 检测规则根本不存在。

- `js.authfront.hardcoded-crypto-key` 补两种真实形态：
  - 自兜底：`keyWord = keyWord || "literal"`
  - 通用兜底：`key = <expr> || "literal"`
  - 变量名放宽到 `(?:key|iv|secret|salt|passphrase|pwd)\w*`
- `js.crypto.ecb-mode` 从 `mode:'ECB'` 扩到覆盖 `mode:CryptoJS.mode.ECB`、
  `mode.ECB`、`CryptoJS.mode.ECB`（无空格写法），严重度 MEDIUM → HIGH。
- 实测：`ase.js:7` 与 `ase.js:10` 双双命中。

## P0-B 库分流传导给 semgrep（消灭固定 300s 超时）

> 复测原文：vendor_detector 只在 js_scanner 内部消费，semgrep 仍对 jquery(285KB)+
> crypto-js(192KB) 跑全量 registry 规则，每次固定浪费 5 分钟。

- `ScannerManager` 新增 `_vendor_split()`，扫描前算出「业务文件清单」并传给扫描器。
- **实测发现 `--exclude` 对显式文件目标不生效**（验证：加了 --exclude 仍扫 10 个文件），
  因此改为只把业务文件作为 semgrep 目标（5 个），不再传整个目录。
- `SemgrepScanner` 新增 `--timeout`（单规则 10s）与 `--max-target-bytes`（1MB）。
- 超时时**回收子进程**（`proc.kill()` + `await proc.wait()`），不再留下僵死 semgrep。
- 目标文件数 > 300 时自动退回目录+排除模式，避免命令行过长。

## P0-C 报告生成崩溃（DB 解耦）

> 复测原文：走完 5 分钟流程，最后收到一个 `PRAGMA journal_mode=WAL` 的 traceback。

- **根因修复**：`Database.connect()` 的 WAL 改为 best-effort，失败降级为默认 journal
  模式并告警，不再让整条命令以裸堆栈结束。
- **兜底**：`_generate_reports` 与数据库解耦——DB 不可用时输出明确告警并降级为
  纯文件模式（`_baseline_trend` 提供本地基线趋势），报告仍能产出。
- 实测：`--report compliance` 正常生成报告，退出码 0。

## P1-A DOM XSS 主链漏报

> 复测原文：`publicLogin.js:93/106` 的 `用户名 .val() → $().after()` 链漏报，
> 因 sink→source 窗口只有 80 字符，而中文模板实际约 97 字符。

- `js.authfront.dom-taint-sink` 窗口 80 → 200，两向保留，补 `document.write`。
- 同位置若同时有端点规则命中，报告层归并为一条（HIGH 为主，端点线索进
  `same_location_rules`），实现"端点与 taint 同行联动提级"。

## P1-B 误报治理（12/42 → 0）

| 误报 | 原因 | 修复 |
|---|---|---|
| `js.proto.bracket-notation` ×7 | `\[.*\]\s*=.*\[.*\]` 把 `dest[j]=src[i]`、`s[19]=...` 全判为原型污染 | 改为只认显式 `__proto__` / `prototype` / `constructor[...]` 键名访问 |
| `js.injection.script-src` ×3 | `\.src\s*=.*\+` 把 `<img>.src='data:image/...'` 判为外部脚本 | 只认 script 上下文或源自 location/document/参数的地址，排除 `data:` |
| `client-only-gate` ×2 | `display\s*[:=]` 命中 HTML 模板串里的 CSS | 改为只认 JS 侧 `.style.display =` |
| SCA 知识库 ×1 | `es6-promise` 挂了 `CVE-2018-14040`（属 Bootstrap，张冠李戴） | 移除错误映射；新增自检测试禁止同一 CVE 映射到多个组件 |

## P1-C 其余漏报

- **Math.random 跨行**：补 `substr/charAt/slice/toString` 逐位生成标识形态 →
  命中 `verify.js:12`。
- **第三方 baseUrl**：从固定域名枚举改为「配置型字段名 + 硬编码公网地址」模式 →
  命中 `verify.js:90 baseUrl:"https://captcha.anji-plus.com/captcha-api"`。
- **教科书式 RSA**：新增 `js.authfront.rsa-no-padding`（RSAUtils / barrett.powMod /
  RSAKey.prototype 指纹，CWE-780）→ 命中 `security.js`。

## 重复计数：非破坏性标注（关键取舍）

复测要求"同文件同行多规则去重/合并"，但直接丢弃条目会让只认 `rule_id` 的下游丢规则
（实测：合并后 `js.proto.proto-access` 等规则从结果里消失，破坏既有契约）。

最终方案：
- **扫描层只标注**：同位置条目写入 `location_group_id` / `same_location_rules` /
  `is_location_primary`，**不丢弃任何条目**；
- **报告层去重**：`group_findings(dedupe_locations=True)` 按 `location_group_id`
  保留主条目，得到"独立位置数"；
- 覆盖率同时给出「发现条数」与「独立位置数」，两者不得混淆。

## 工程与体验（P2）

- **版本号治理**：`pyproject.toml` 3.1.0 → 6.1.0；`__version__` 单一来源；
  新增 `version_mismatch_warning()`，扫描横幅自报版本 + 规则包路径 + 规则哈希。
  实测即刻暴露真问题：**已安装发行版元数据是 2.2.0**，与运行的 6.1.0 不一致。
- **stdout 纯净**：`--format json/sarif` 下横幅、覆盖率、告警、报告生成提示全部改走
  stderr；实测 `stdout` 可被 `json.load` 直接解析（此前混入"语言别名: js -> javascript"
  等行，管道无法消费）。
- **coverage 进结构化输出**：新增 `<results>.manifest.json` sidecar，含
  `execution_manifest` + `coverage` + `vendor_excluded_files`，保持原有裸数组契约不变。
- **元数据语义对齐**：`in_comment`（事实：命中行是注释）与 `rule_comment_aware`
  （规则是否声明注释感知）分开表达，消除"注释命中却标 scan_comments:false"的矛盾。
- **靶场回归制度（复测六.#1）**：新增 `tests/fixtures/target-idc-login/`（10 个样本
  + `baseline.json`）与 `tests/unit/test_target-idc_regression.py`（30 项），
  锁定「必需命中 / 必需不命中 / 条数与独立位置数 / 库分流 / semgrep 目标清单」。

## 测试

| 项 | 结果 |
|---|---|
| 新增靶场回归 `test_target-idc_regression.py` | 30 passed |
| `test_v6_audit_capability.py` | 62 passed |
| 核心 + JS 相关全量回归 | **316 passed** |
| 技能包 self_check | 3/3 PASS |
| 既有 semgrep `p/owasp-java` 断言 | 已修正为实际保留的规则集（该规则集 v3.0 起被有意移除） |
| 既有 playground 缺失夹具 | 3 项由 ERROR 改为显式 SKIP（附原因） |

## 靶场实测（第二轮 vs 第三轮）

| 指标 | v6.0（第二轮） | v6.1（本轮） |
|---|---|---|
| ase.js 固定 AES 密钥 | ❌ 漏 | ✅ 命中（ase.js:7） |
| ECB 模式 | ❌ 无规则 | ✅ 命中（ase.js:10） |
| DOM XSS 可利用链 | ❌ 仅 LOW 端点提示 | ✅ HIGH（93/106） |
| Math.random 生成 uuid | ❌ 漏 | ✅ 命中（verify.js:12） |
| 公网验证码地址 | ❌ 漏 | ✅ 命中（verify.js:90） |
| 教科书式 RSA | ❌ 漏 | ✅ 命中（security.js） |
| 明确误报 | 12 | **0** |
| 独立位置数 | 约 34（含重复计数） | 33（条数 41，已按位置标注） |
| semgrep 超时 | 300s 固定超时 | 只扫 5 个业务文件 + 单规则 10s + 子进程回收 |
| 默认报告 | traceback 崩溃 | 正常生成，退出码 0 |
| 结构化 JSON | 裸数组，含 stdout 污染 | 纯 JSON + `.manifest.json` sidecar |
| 覆盖率 | 仅人类可读 | 进 sidecar，CI 可消费 |

## 本轮未做（继续留在待办）

- 动态审计（chrome-devtools-mcp 适配层、加密参数入口定位、黑盒验证矩阵自动产出）。
- 报告 DOCX/HTML 专业版模板重做（当前仍是 Markdown 合规报告）。
- `--quiet` 参数与更细的失败任务汇总报告。
