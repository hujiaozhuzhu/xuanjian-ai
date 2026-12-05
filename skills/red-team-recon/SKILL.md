---
name: red-team-recon
description: |
  当需要进行信息收集、子域名枚举、端口扫描、指纹识别、资产测绘、攻防演练等任务时使用此技能。 触发词包括：信息收集、侦察、子域名、端口扫描、指纹识别、资产测绘、FOFA、Hunter、攻防演练、空间搜索、被动信息收集、主动信息收集、WAF识别、CMS识别、前端框架识别。
agent_created: true
---

# red-team-recon · 信息收集与指纹识别 Skill

> 红队信息收集专项 Skill。覆盖被动/主动信息收集、指纹识别、资产测绘全流程。

---

## 一、触发场景

本 Skill 在以下场景自动触发：

1. 用户要求对某个目标进行信息收集或侦察
2. 用户提到子域名枚举、端口扫描、指纹识别等关键词
3. 用户要求进行资产测绘或空间搜索（FOFA/Hunter/Shodan）
4. 用户准备开始一个新的渗透测试项目（Phase 1 侦察阶段）

---

## 二、标准工作流（Phase 1 侦察阶段）

按以下顺序执行，不要跳步：

### Step 1：被动信息收集（优先，低噪音）

```
目标：不触碰目标资产，从第三方获取信息

执行动作：
  - 子域名枚举：subfinder / OneForAll / amass
  - 空间搜索：FOFA / Hunter / Shodan
  - WHOIS / DNS记录分析
  - 企业工商信息：天眼查 / 企查查
  - JS文件敏感信息提取：LinkFinder / SecretFinder

输出归档：work-space/[目标]/recon/passive/
```

### Step 2：指纹识别（确定技术栈）

```
目标：识别目标使用的 Web 服务器、CMS、前端框架、中间件

执行动作：
  - CMS 识别：WhatWeb / CMSmap / 手工（meta 标签 / Generator 标签）
  - 前端框架识别：
      Vue：__vue__ 属性 / data-v- 特征
      React：__reactInternalInstance 属性
      Angular：ng-version 属性
      Webpack：__webpack_require__ 特征
  - 中间件识别：Web 服务器（Apache/Nginx/IIS/Tomcat）、应用服务器（WebLogic/JBoss）
  - Favicon Hash 计算 → FOFA 关联（icon_hash="xxxxx"）

输出归档：work-space/[目标]/recon/fingerprint.json
```

### Step 3：主动信息收集（谨慎，可能触发 WAF）

```
目标：直接探测目标资产，获取端口、服务、目录信息

执行前检查：
  ✅ 是否已识别 WAF？（wafw00f / 手工测试）
  ❌ 强 WAF 环境严禁大流量扫描！

执行动作：
  - 端口扫描：nmap / masscan（限频：每次最多扫描 100 端口）
  - 目录扫描：dirsearch / gobuster / feroxbuster
  - WAF 识别：wafw00f / 手工（观察响应头 / 拦截页面）
  - API 端点提取：JS 逆向 / Swagger 文档

输出归档：work-space/[目标]/recon/active/
```

### Step 4：前端逆向预备（若有登录口）

```
目标：识别前端加密机制，为后续测试做准备

执行动作：
  - 定位核心登录组件（grep -r "login\|checkLogin"）
  - 识别加密开关（GET /sysGlobalParams/getGlobalParam）
  - 判断是否需要逆向加密算法

若需要逆向：
  → 触发 red-team-frontend-reverse Skill
```

---

## 三、核心工具速查

详细工具列表见 `references/01_工具速查表.md`。

常用命令速查：

```bash
# 子域名枚举
subfinder -d target.com -o subs.txt

# 存活检测
httpx -l subs.txt -o alive.txt

# 指纹识别
whatweb -i alive.txt

# Favicon Hash 计算（Python）
python3 -c "
import mmh3, requests, codecs
r = requests.get('https://target.com/favicon.ico')
favicon = codecs.encode(r.content, 'base64')
hash = mmh3.hash(favicon)
print('icon_hash:', hash)
"
```

---

## 四、红队红线（强制执行）

```
[铁律1] WAF评估优先制
  └── 先摸清防护边界，强 WAF 严禁盲目大流量扫描

[铁律2] 功能探索优于测试
  └── 严禁无序盲打，必须先遍历页面功能与业务蓝图

[铁律3] 限频阻断策略
  └── 自动化循环任务：循环 10 次后强制间隔休眠 60 秒
```

---

## 五、与其他 Skill 的协同

```
red-team-recon（本 Skill）
  ↓ 输出：技术栈信息、API 端点、加密开关状态
red-team-frontend-reverse
  ↓ 输出：加密算法、密钥、API 端点
red-team-web
  ↓ 输出：Web 漏洞列表、初始立足点
red-team-internal
  ↓ 输出：域控权限、横向移动路径
red-team-workflow
  ↓ 输出：完整报告
```

---

## 六、参考资料

本 Skill 的详细技术细节存储在 `references/` 目录：

| 文件 | 内容 |
|------|------|
| `references/01_被动信息收集.md` | 搜索引擎语法、子域名枚举、WHOIS、空间搜索 |
| `references/02_主动信息收集.md` | 端口扫描、服务探测、目录扫描、WAF 识别 |
| `references/03_指纹识别与资产测绘.md` | CMS 识别、前端框架识别、Favicon Hash、FOFA 语法 |
| `references/04_攻防演练规则与报告.md` | HW 规则、评分标准、报告编写规范 |
| `references/01_指纹识别与资产测绘细则.md` | 指纹识别专项 Skill 详细文档 |
| `references/01_工具速查表.md` | 红队常用工具清单与速查命令 |

---

**版本**：v1.0
**最后更新**：2026-06-15
**状态**：✅ 已完成
