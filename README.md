# 玄鉴 XuanJian AI

> 多语言静态/动态代码审计 · 黑盒测试 · 红队打点 · App 脱壳审计 · 专家级渗透报告（绿盟模板）
>
> **v6.0.0** — 自底重写，轻量、健壮、干净。

## 能力矩阵

| 引擎 | 能力 | 适配 |
|---|---|---|
| `engines/static` | 多语言 SAST：弱加密 / 硬编码 / 注入 / 反序列化 / 危险函数 | Semgrep + 自定义规则包（Java/Python/JS/Go） |
| `engines/dynamic` | 动态 / 运行时审计 | nuclei + HTTP 探针 |
| `engines/blackbox` | 黑盒测试：认证绕过 / 越权 / 注入 | httpx 探针集 |
| `engines/redteam` | 红队打点：侦察 / 攻击链编排 / PoC | recon + 攻击链 + PoC 模板库 |
| `engines/mobile` | App 脱壳 + 审计 | apktool / jadx / Frida hook 生成 |

## 设计要点

- **健壮**：pydantic 强类型；每引擎隔离（一个崩不挂整扫）；外部工具缺失优雅降级；重试退避；流式进度。
- **轻量**：引擎是薄适配器而非重造轮子；懒加载；最小核心依赖；`mcp` / `mobile` 为可选 extras。
- **诚实标注**：三态 `verified_local` / `simulated` / `manual_required`，任何下游层（CLI/MCP/Web/报告）不得提升置信度。
- **Web 控制台**：FastAPI + 零构建原生 JS SPA，WebSocket 实时进度，默认绑定 127.0.0.1，API Key 认证。
- **报告**：绿盟模板专家级渗透报告（docx + html）。

## 安装

```bash
pip install -e .             # 核心
pip install -e ".[mcp]"      # + MCP server
pip install -e ".[mobile]"   # + Frida
pip install -e ".[dev]"      # + 测试/lint
```

外部工具（按需）：`semgrep`、`nuclei`、`apktool`、`jadx`、`frida-server`。缺失时引擎自动跳过并标注 `manual_required`，不会报错。

## 快速开始

```bash
xuanjian scan -t ./src --engines static                       # 静态审计
xuanjian scan -t https://target --engines dynamic,blackbox    # 黑盒 + 动态
xuanjian scan -t app.apk --engines mobile                     # App 脱壳审计
xuanjian list                                                 # 列出扫描
xuanjian report <scan_id> --template nsfocus                  # 生成绿盟报告
xuanjian serve                                                # 启动 Web 控制台
```

## 安全红线

- 默认绑定 127.0.0.1；API Key 认证（`XUANJIAN_API_KEY`）。
- PoC 生成默认关闭（`XUANJIAN_ENABLE_POC=1` 开启）。
- 仓库仅包含代码与脱敏样本；业务数据与工具/技能分离管理。

## 许可证

MIT
