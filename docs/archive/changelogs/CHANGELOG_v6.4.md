# 玄鉴 v6.4.0 变更日志（第五轮：把「仍缺的」全部补齐）

> 基线：v6.3.0
> 本轮动因：v6.3 结尾自列的缺口 —— 目录爆破、验证码/锁定/会话固定、业务逻辑、报告专业版，
> 以及挂了两轮的 `enterprise_task` 语法错误。
> 回滚点：`git checkout pre-iterate-r5-20261023-1653`

---

## 一、目录探测 `probe dirs`（补「目录爆破」）

### 核心不是字典，是软 404

多数站点对任意路径返回「200 + 同一张错误页」。没有基线判定的目录扫描，
会把几百条错误页全报成「存在」——比不扫更糟。

```
先取 3 个随机 token 建基线
  → 同状态 + 正文相似度 ≥ 0.94  → 判定软 404
  → 候选路径必须「不与基线签名相似」才算真实存在
```

实测（本地桩，硬 404 环境）：基线 HTTP 404 / 70 字节，191 条字典测 37 条命中 4 条，
分别落在 `admin/`、`admin/login`、`login`、`index.html`，无一条误报。

### 分类与定级

| kind | 含义 | 定级 |
|---|---|---|
| `directory-listing` | 响应含 `Index of /` | HIGH |
| `confirmed` | 200 且与基线不同 | 按路径语义 HIGH/MEDIUM/LOW |
| `protected` | 401 / 403（存在但需认证） | MEDIUM |
| `redirect` | 30x | INFO |

字典：内置 191 条高价值路径（后台/配置/备份/接口文档/监控/编辑器/版本库残留），
支持 `--wordlist` 外挂 dirsearch 字典、`--ext all` 追加备份后缀。

---

## 二、认证检查 `probe auth`（补「验证码次数 / 锁定 / 会话固定」）

### 四项判定

| 判定 | 依据 |
|---|---|
| `no-protection` | 连续 N 次错误口令，响应无任何变化 → HIGH |
| `rate-limited` | 出现 429 / 503 |
| `captcha-triggered` | 失败若干次后响应里新出现验证码要素 |
| `account-locked` | 命中锁定/冻结/过于频繁关键词 → 立即停手并 HIGH |

### 安全护栏（这轮最该守住的东西）

- 只用**错误口令**，禁止撞库；默认 3 次，超 3 次必须 `--accept-lockout-risk`，硬上限 10 次
- **出现锁定信号立即 break**（实测第 2 次就停，不再继续踩）
- 会话固定检查需要**显式提供**有效账号口令，独立会话执行，不被失败尝试污染

### 会话固定的判据

只认「登录前后会话标识名与值都没变」；登录后新增会话标识不算缺陷。
`JSESSIONID=abc` → 登录后仍是 `abc` = 固定；`abc` → `xyz` = 正常轮换。

---

## 三、业务逻辑 `probe logic-plan`（补「不可机检」的交付）

业务逻辑越权确实不可机检——但「不可机检」不等于「不用交付」。

生成 8 组**请求级**用例：改价/改数量、IDOR、批量赋值、重放幂等、并发竞争、
验证码接口滥用、退出与改密后会话失效、流程跳跃。

每组含：为什么 → 步骤 → 安全预期 → 留证要求。完全离线，不需授权。

---

## 四、报告 `report build`（补「DOCX/HTML 专业版」）

选 HTML 而不是 DOCX 的理由：本机无 python-docx，渲染链长；HTML 单文件可直接打印 PDF。

### 固定章节

```
结论摘要（命中数 / 主题数 / 分级计数）
→ ① 硬编码 → ② 弱加密 → ③ 构造链
→ 问题主题详情（结论/影响/位置/黑盒验证动作）
→ 动态探针（headers / assets / traversal / dirs / auth）
→ 人工验证计划
→ 覆盖率与免责
→ 附录明细
```

### 三条自遵守的约束

- 颜色全部走 CSS 变量（`--sev-crit` 等），无渐变、无毛玻璃
- 不用 emoji 充当等级标记，等级用文字 + 颜色变量
- 零命中必须写「0 命中不等于安全」，不写「无风险」

实测产物 24.8K 字符 / 6 个主题 / 5 类探针结论全部正确归位。

---

## 五、顺手修掉的遗留

`enterprise_task/cli_commands.py:316/334`：`Table(title=..., box.ROUNDED, ...)`
位置参数跟在关键字参数后 → SyntaxError，导致 `compileall fp_sentinel/` 整包失败。
改为 `box=box.ROUNDED`。**整包 compileall 现在首次全绿**。

---

## 六、CLI 全景（本轮后）

```
fp-sentinel probe headers     响应头 / CSP / Cookie 三属性
fp-sentinel probe assets      SRI / 混合内容 / sourcemap
fp-sentinel probe traversal   路径遍历（1.4 万条字典）
fp-sentinel probe dirs        目录探测（软 404 基线）
fp-sentinel probe auth        次数限制 / 验证码 / 锁定 / 会话固定
fp-sentinel probe logic-plan  业务逻辑人工用例（离线）
fp-sentinel probe wordlist    字典导出（离线）
fp-sentinel probe all          headers + assets + traversal 合并
fp-sentinel audit group       --themes 收敛为问题主题
fp-sentinel report build      HTML / Markdown 交付报告
```

---

## 七、测试

| 项 | 结果 |
|---|---|
| 新增 `tests/unit/test_v64_probe_ext.py` | 27 项 |
| 全量回归 | **465 passed / 3 skipped** |
| 整包 compileall | 首次全绿 |
| 技能 self_check | 3/3 |

关键回归断言：

- 软 404 环境**零命中**（这条最容易被后续改动破坏）
- 锁定信号出现即停（`attempts == 2`）
- 未确认锁定风险时 `attempts>3` 直接报错
- 会话标识轮换 → 不判固定
- HTML 报告无 emoji、无 `linear-gradient`、`<script>` 被转义
- 目录探测不把「200」当存在

---

## 八、仍未做的（说清楚，不留悬念）

| 缺口 | 原因 |
|---|---|
| 目录爆破并发提速 | 刻意不做：并发会打穿限速、更易触发风控。需要时用外部工具跑同一份字典 |
| 会话固定「旧会话是否仍有效」 | 需要登出后再用旧 Cookie 回放，涉及状态改写，超出只读边界 |
| 测试账号/内网 IP 发现 | 依赖资产清单与历史情报，不是探测能解决的 |
| DOCX 导出 | 本机无 python-docx；HTML→PDF 已能满足交付 |
