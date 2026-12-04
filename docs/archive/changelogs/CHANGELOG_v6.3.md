# 玄鉴 v6.3.0 变更日志（第四轮：补齐「还差」的三项 + 路径遍历字典）

> 基线：v6.2.0（第三轮整改）
> 本轮动因：第三轮复盘末尾自列的「还差」清单 —— 报告级语义聚合、动态审计、黑盒项。
> 回滚点：`git checkout pre-iterate-r4-20261023-1539`

---

## 一、报告级语义聚合（`reporting/themes.py`）

v6.2 只做到**位置级去重**：同一行多规则合并成一条，41 条 → 33 处。
但报告读者要的不是"33 处"，而是"这个登录口到底有几个问题"。本轮补上这一层。

### 机制

- 9 个固定主题，顺序锁定：凭据暴露 → 前端保护失效 → 硬编码 → 门禁错位 →
  注入链 → 组件治理 → 信息暴露 → 传输策略 → 未归类
- 每条主题带四段内容：**结论**（一句话定性）、**影响**（为什么是问题）、
  **命中位置**（去重后）、**黑盒验证动作**（怎么在浏览器里确认）
- 主题等级取成员中的最坏等级

### 硬约束

| 约束 | 原因 |
|---|---|
| 每条 finding 必须恰好落进一个主题 | 「没归类」和「没问题」是两件事 |
| `unclassified` 主题必须存在 | 静默丢弃比误报更危险 |
| 零命中时必须写明「0 命中 ≠ 安全」 | 防止把"扫过了"读成"没问题" |

### 实测（target-a 靶场）

```
21 条命中 → 6 个问题主题
  凭据在客户端明文可取            HIGH    3
  硬编码密钥与内部凭据            HIGH    2
  客户端门禁与信任边界错位        MEDIUM  2
  DOM 型注入可组合链              HIGH    9
  老旧组件与第三方依赖治理缺失    MEDIUM  4
  传输与浏览器安全策略缺陷        LOW     1
```

CLI：`fp-sentinel audit group --results-file r.json --themes [--json]`

---

## 二、动态探针（`probe/`，新包）

静态 JS 判不了的三类项，搬到线上确认。

### 命令

```bash
fp-sentinel probe headers   --url <page> --i-have-authorization
fp-sentinel probe assets    --url <page> --i-have-authorization
fp-sentinel probe traversal --url "<inj?file=a.txt>" --param file --i-have-authorization
fp-sentinel probe all       --url <page> --traversal-url <inj> --param file --i-have-authorization
fp-sentinel probe wordlist  --kind traversal --out traversal.txt      # 本地生成，不联网
```

### 覆盖项

| 模块 | 覆盖 |
|---|---|
| `headers_check` | CSP 缺失 / unsafe-inline / unsafe-eval / 通配 script-src / 缺 object-src / 缺 base-uri / 缺 frame-ancestors、HSTS、nosniff、Referrer-Policy、Server 版本泄漏、Cookie 的 Secure / HttpOnly / SameSite（含 SameSite=None 缺 Secure） |
| `assets_check` | 跨域脚本缺 SRI、同源缺 SRI、混合内容、内联脚本计数、sourceMappingURL、`.map` 可公开下载 |
| `traversal` | 路径遍历在线验证（详见第三节） |

### 授权门禁（fail-closed）

动态探针是主动行为，必须先声明授权：

- `--i-have-authorization`，或环境变量 `FP_SENTINEL_AUTHORIZED=1`
- 未声明 → 打印提示 + **退出码 2**，不降级、不绕过
- 静态 `scan` 保持完全离线（路由表规则 1 的 guard 未变）

### 安全护栏（写死）

- 只发 GET；不带 Cookie / 认证头；不写任何服务端数据
- 默认 0.2s/请求；单次运行硬性预算（默认 120）
- 命中即停（默认 1 个目标文件），不做穷举
- 不改 TLS 校验（除非显式 `--insecure`）

### 端到端实测（本地回环桩服务）

```
probe all --url http://127.0.0.1:8899/ \
          --traversal-url "http://127.0.0.1:8899/down?file=a.txt" --param file

HIGH   Cookie ck_pw 缺少 HttpOnly
HIGH   sourcemap 文件可公开下载（app.js.map）
HIGH   跨域外链脚本缺少 SRI
MEDIUM Cookie 未声明 SameSite / 未配置 CSP
LOW    版本泄漏 / 缺 nosniff / 缺 Referrer-Policy
路径遍历：确认可读取 /etc/passwd（第 3 条载荷命中，1 项）
实际请求数 7
```

---

## 三、路径遍历字典（13,968 条）

### 为什么是"生成"而不是"抄一份 txt"

四个维度做笛卡尔积再去重，每条载荷都能说清来历，也能按需裁剪：

| 维度 | 内容 |
|---|---|
| 编码（21 种） | 原始/反斜杠、URL 单双三重编码、半编码、`%u` 与全角变体、UTF-8 超长、`....//`、`..;/`、路径参数 |
| 回溯深度 | 1–8 层；加强组 9–16 层 |
| 目标文件（48 个） | Linux 38 个（passwd/shadow/ssh key/proc/env/.env/web.xml/server.xml…）+ Windows 10 个（win.ini/boot.ini/web.config/applicationHost…） |
| 入口前缀（9 个） | `/var/www/html/`、tomcat ROOT、`C:\inetpub\wwwroot\` 等（按 OS 配对，避免无效组合） |

规模：**13,968 条**（去重后，linux 11,520 / windows 2,448）

### 两个实现细节

1. **拼接归一化**：`../` + `/etc/passwd` 直接相加是 `..//etc/passwd`（噪音），
   改为 `../etc/passwd`。字典干净一点，线上预算才不浪费。
2. **显式 `--level` 不再叠加深度加强组**：否则 `--level 1,2` 仍吐 9~16 层，
   是隐藏的语义 bug（测试抓到的）。

### 随包与一致性

- `fp_sentinel/data/traversal_payloads.txt.gz`（39.8 KB，13,968 行）
- 生成器是唯一真源；gz 与生成器逐条一致由单测把关（防止漂移）
- 导出给第三方工具：`probe wordlist --out traversal.txt`

### 在线的判定口径

只认**已知文件的强特征**（`root:x:0:0:`、`[boot loader]`、`-----BEGIN RSA PRIVATE KEY-----`…），
不认"状态码 200"或"长度变了"。另外两条防假阳规则：

- 基线响应本身命中特征 → 直接停，判定"统一报错页夹带内容，需人工确认"
- 响应长度与基线完全一致 → 视为公共页，不算命中

未命中时必须写「未命中 ≠ 不可遍历」，并说明只证明了哪 N 条载荷在该参数上无效。

---

## 四、测试

| 项 | 数量 |
|---|---|
| 新增 `tests/unit/test_v63_themes.py` | 17 |
| 新增 `tests/unit/test_v63_probe.py` | 52 |
| 全量回归 | **438 passed / 3 skipped** |

关键断言：

- 字典规模 10,000–20,000（用户要求区间，钉死防漂移）
- 字典唯一性、必备编码形态、OS 覆盖、无拼接痕
- 随包 gz 与生成器逐条一致
- 每条 finding 恰好落一个主题；probe.* 不得全落到未归类
- 授权门禁在无声明时抛异常；环境变量可放行
- 遍历命中即停、预算上限、基线污染时停手、同长度不误判
- Cookie 三属性按"是否凭据命名"分级（HIGH vs MEDIUM）

---

## 五、技能包

- 新增 `rules/10-dynamic-probe.md`：静态离线 vs 动态授权的硬边界、限速/预算、结论口径
- `rules/01-routing-table.yaml` 新增「规则 7：Web + 动态确认」，规则 1 的 guard 收紧为"静态扫描必须完全离线"
- `rules/09-checklist-rule-map.md`：D2（SRI/CSP）→ 已实现；D3（sourcemap/版本泄漏）→ 部分实现（调试接口/测试账号仍缺目录枚举）
- self_check 3/3 通过，两份技能目录一致

---

## 六、仍然没有的（诚实边界）

| 缺口 | 原因 | 下一步 |
|---|---|---|
| 目录/接口爆破 | 需要请求预算模型 + 404 基线判定，比遍历更易触发风控 | 独立 `probe dirs` 子命令 |
| 验证码次数、账号锁定、会话固定 | 需要多轮状态交互（POST + 会话保持），当前探针只做只读 GET | `probe auth` 需带会话与限次策略 |
| 业务逻辑越权 | 依赖业务语义，机检不可能覆盖 | 人工用例 + 报告模板约束 |
| 报告 DOCX/HTML 专业版 | 仍是 Markdown 合规报告 + 渲染层 | 与 report generate 模板合并 |
