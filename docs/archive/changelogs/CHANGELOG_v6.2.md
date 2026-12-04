# fp_sentinel v6.2.0 — 第三轮整改版（工程可用性 + 压缩库误报治理）

发布日期：2026-10-23
依据：
1. 《玄鉴 v6.1 第三轮实战复盘（target-a 登录口）》（压缩 min 库新场景，73% 误报）
2. 《玄鉴 v6.1 第三轮复测复盘》（同一 IDC 靶场，发现"完整管线无限挂死"新 P0）

回滚点：Git 标签 `pre-iterate-r3-20261023-1105` + 源码快照 `xuanjian-ai-src-pre-r3-20261023-1105.tar.gz`

一句话：**这一轮修的是"扫描器死了之后系统还能体面地活着"，以及"压缩库一进场就崩掉的误报率"。**

---

## P0-1 完整管线无限挂死（第三轮复测唯一新引入 P0）

> 复测原文：v6.0 尚有 300s 超时兜底（机制粗暴但能退出），v6.1 反而退化成无限等待。

### 根因

本机 semgrep 处于"进程启动即挂死"状态（`semgrep --version` 60s+ 不返回）。
任何扫描级优化（`--timeout`、`target_files`、`--jobs`）都救不了一个起不来的二进制。

### 修复（三层）

1. **扫描器健康探活**：扫描前跑 `--version`（≤8s）。失败即 SKIP，原因写入覆盖率
   sidecar，绝不阻塞主管线。
   - 实测：本机 semgrep 1.175.0 探活 3.6–4.5s，稳定通过。
2. **管理器级看门狗**：单扫描器总时长上限（默认 600s，可配 `scanner_timeout`），
   超时 `wait_for` 取消任务 → 扫描器内部 `CancelledError` 分支 kill 子进程 → 继续
   聚合其余结果。
3. **失败降级契约**：输出 `[SKIP] semgrep: 超出管理器上限 600s，已终止该扫描器；
   其余扫描器结果照常返回`——"扫描器损失"与"扫描失败"概念分离。

实测：同一命令从 **300s 超时 / 无限挂死 → 15 秒完成，exit 0，报告正常生成**。

## P0-B `--scanner js` 单引擎入口（管线不可用时的合法出路）

第三轮实战因管线不可用，改用 `JSScanner` 类直调，代价是丢失覆盖率/库分流/分组能力。

新增扫描器别名：`--scanner js`（→ `js_scanner`）、`py`、`go`、`java`、`semgrep`、`bandit`。
直调不再必要，且保留全部管线能力。

## P0-A 压缩 min 库误报（73% → 0）

### 三个根因，逐一修掉

| 根因 | 修复 |
|---|---|
| **vendor 判定漏算 `.min.js` 文件名标记**：`support` 只认 `minified:/size:/header:`，漏了 `filename:`，导致 `jsencrypt.min.js`（压缩文件名 + 超长行两项特征）仍被判为业务代码 | `support` 纳入 `filename:` |
| **指纹库缺 jsencrypt / jquery.cookie**：`/*! JSEncrypt v2.3.1 */` 就躺在文件头却没人提 | 新增 jsencrypt、jquery-cookie 条目；jquery.cookie 排到 jquery 之前，不再错归 |
| **没有通用横幅提取** | 新增 `extract_header_banner()`：`/*! Name vX.Y.Z */`（含多行 `/*!\n * Name vX */` 形态），前缀归一（`jQuery JavaScript Library` → jquery） |

实测：`jsencrypt.min.js` 单文件 13 条误报（3 CRITICAL + 3 HIGH）→ **0**，
且正确识别为 `jsencrypt@2.3.1` 走 SCA；`jquery.cookie` 独立成项。

### 压缩产物兜底：降级而非折叠

对"没被指纹库认出、但明显是压缩产物"的文件（单行 ≥500 字符），
**不丢弃、不折叠**——保留逐条位置（业务 bundle 里可能真有 `eval(userInput)`），
但把 CRITICAL/HIGH 降到 MEDIUM 并记录 `metadata.severity_was`，
再追加 1 条 `js.minified.aggregated` INFO 汇总。

> 取舍说明：初版实现是"同文件全部命中折叠成 1 条 INFO"（照复测字面），
> 但实测打回了 v6.1 的 2048 条压缩包多位置用例——折叠等于把真信号埋了。
> 改为"降级 + 汇总"，既满足"禁止业务级 CRITICAL/HIGH 直出"，又不丢位置信息。

## P0-C severity 与置信度/来源联动

1. **置信度上限**：`confidence ≤ 0.6` 禁止映射 CRITICAL/HIGH；`< 0.4` 上限 LOW。
   - 同时按证据上调已确证规则的置信度（dom-taint-sink 0.55→0.65、md5-password 0.6→0.7、
     key-echo 0.5→0.7、rsa-no-padding 0.6→0.7），避免"真阳被上限误伤"。
2. **通用 XSS sink 调级**：见到 `.val()`/location/params 等可控来源才维持 HIGH，
   否则降 MEDIUM。`innerHTML = s1[i] + "已安装！"` 这类本地拼接不再刷 HIGH。
3. **sink 规则收紧**：`innerHTML` 要求右侧是动态值（不以引号开头），
   纯静态模板 `innerHTML="<center>...</center>"` 不再命中。
4. **hidden-field-trust 收窄**（第三轮 4/4 误报）：
   从"任意 `.val()` + 比较"改为**只认安全命名字段**的取值
   （pubexponent/pubmodules/publicKey/secretKey/token/nonce/…）。
   `$yhdm.val()==''` 这类普通输入框非空校验不再命中；
   `$('#pubexponent').val()` 仍然命中。

## P1-A 漏报规则补齐（对照 24 项检查单逐条转化）

| 新规则 | 覆盖检查单 | 第三轮样本 |
|---|---|---|
| `js.authfront.credential-in-cookie` | C6 记住我/cookie 令牌 | `$.cookie('ck_pw', mm, {expires:7})` |
| `js.authfront.credential-in-storage` | C6 localStorage 令牌 | — |
| `js.authfront.base64-password` | B2 弱实现 | `mmVal = base64encode(mmVal)` |
| `js.legacy.activex` | D2 遗留组件 | `new ActiveXObject(...)` / ShockwaveFlash / FSO |

细节：
- Cookie 规则**只认写入**（名字后跟逗号），排除读取与 `null` 清除动作
  （初版把 `$.cookie('ck_remember')` 读取也报了 4 条）。
- `jzmm`（记住密码开关）不算凭据，移出关键字表。

## P1-B 规则文案按密钥类型分流

`hardcoded-crypto-key` 命中后判断密钥类型：
- RSA 公钥（`MIIBIjAN...` / `publicKey`）→ "公钥本身可公开，真实风险是密钥对来源与轮换机制"
- 私钥（`BEGIN PRIVATE KEY`）→ "私钥泄露即身份可被完全冒用，须立即轮换"
- 对称密钥 → 保留原文案

第三轮那条最有价值的命中（H-01 公钥硬编码）不再配"可被离线破解"的错误定性。

## 新增能力：HTML 内联脚本扫描

登录口大量业务逻辑写在内联 `<script>` 里，此前完全没扫。现在：
- `.html/.htm` 纳入扫描，用 `mask_html_inline_scripts()` 只保留内联脚本行
  （行号不变，可精确回指 HTML 行号），外链 `<script src=...>` 跳过。
- HTML 永不参与库判定（`skip:html-container`），避免整页被误判为库文件。
- 实测新增命中：`index.html:206` Base64 口令、`kjjc_detectActiveX.html` ActiveX 栈。

## 回归测试集扩充（第一轮 P0 建议至今未闭环 → 现在闭环）

| 回归集 | 项数 | 锁定内容 |
|---|---|---|
| `tests/fixtures/target-idc-login/` | 31 | 明文业务 JS 场景（第 1/2 轮） |
| `tests/fixtures/target-a-login/` | **19（新）** | 压缩 min 库 + HTML 内联场景（第 3 轮） |
| `tests/unit/test_v62_hardening.py` | **34（新）** | 看门狗/探活/别名/置信度上限/压缩降级/新规则 |

target-a 靶场锁定：4 项真阳必须命中、5 类误报必须不命中、压缩库不得直出高危、
jsencrypt 版本必须提到 2.3.1。

## 技能包与文档（P2）

- 新增 `rules/09-checklist-rule-map.md`：**检查单 → 规则 转化跟踪表**
  （复测点名"转化通道三轮都没建立"）。逐条写明 rule_id 或"未实现+原因"，
  并规定"加规则必须登记本表 + 补回归样本"。
- `rules/01-routing-table.yaml`：补扫描器别名、探活/SKIP、扫描器损失≠失败、
  压缩产物降级、HTML 内联扫描等执行约束。
- `rules/04-report-format.md`：新增「压缩产物与库级命中」强制节
  （降级命中不得当业务高危上报；密钥结论必须先判断类型）。
- 版本号 6.1.0 → 6.2.0，与两轮复盘对齐。

---

## 第三轮靶场实测对比

| 指标 | v6.1（第三轮实战） | v6.2（本轮） |
|---|---|---|
| 发现条数 / 独立位置 | 22 / — | **21 / 21** |
| 硬误报率 | ≈73%（17.5/22） | **硬误报 0**（21/21 逐条复核；其中 6 条 innerHTML/document.write 为本地拼接线索，已降 MEDIUM） |
| 压缩库直出 CRITICAL/HIGH | 6 条（3C+3H） | **0 条** |
| jsencrypt | 未识别，13 条误报 | **识别为 jsencrypt@2.3.1，走 SCA** |
| jquery.cookie | 错归 jquery | **独立成项** |
| hidden-field-trust | 4 条误报 | **0 条** |
| 口令写 Cookie | 漏 | **命中 ew_login.js:165** |
| Base64 口令 | 漏 | **命中 index.html:206** |
| ActiveX 老 IE 栈 | 漏 | **命中 kjjc_detectActiveX.html ×3** |
| 公钥硬编码文案 | 错写"对称密钥可被离线破解" | **按公钥类型改写** |
| 完整管线 | 300s 超时 / 无限挂死 | **15s 完成，exit 0** |
| `--scanner js` | 不支持（需直调） | **支持，保留全部管线能力** |

对人工基线的覆盖（第三轮人工 14 项 → 定稿 9 项）：
定稿报告里与静态前端相关的 **6 项已被机检覆盖**——
L-01 口令写 Cookie、L-02 Base64 口令、W-02 ActiveX 老 IE 栈、
H-01 公钥硬编码、H-03 jsencrypt 版本、H-02 jQuery 版本未知（ADVISORY）。
BR-02（CXF 服务目录暴露，8.5）属服务端配置，静态 JS 扫描天然不覆盖。

## 测试

| 项 | 结果 |
|---|---|
| 新增 `test_target-a_regression.py` | 19 passed |
| 新增 `test_v62_hardening.py` | 34 passed |
| 全量回归 | **379 passed / 3 skipped** |
| 技能包 self_check | 3/3 PASS（两份技能目录已同步） |
| 完整管线端到端（含 semgrep） | 15s / exit 0 / 报告产出 |

## 仍未做（下一轮）

1. **报告级根因聚合**：第三轮期望"22 条聚成 3 条主题"，本轮只做到
   位置级去重 + 压缩产物汇总，语义聚类（把 4 条 cookie/3 条 ActiveX 合成 1 个主题）
   还需设计。
2. **CSP/SRI 有效性、sourcemap 外泄、调试接口**（D2/D3）需读响应头与目录探测，
   属动态审计范畴。
3. **服务端强制力类结论**（C3/C6 的 Secure/HttpOnly/SameSite、验证码次数限制）
   静态 JS 无法判定，仍必须黑盒。
4. 动态审计增强（chrome-devtools-mcp 适配层）与 DOCX/HTML 专业版模板。

## 已知遗留

- `fp_sentinel/enterprise_task/cli_commands.py:316` 存在既有语法错误
  （`box.ROUNDED` 位置参数在关键字参数之后），本轮未修改；
  它会导致 `compileall fp_sentinel/` 退出非零，但不影响扫描路径。
