---
name: red-team-workflow
description: |
  当需要进行渗透测试全流程管理、工作流编排、报告生成、经验沉淀、案例查询、四阶段闭环、侦察阶段、测试阶段、报告阶段、闭环阶段等任务时使用此技能。 触发词包括：渗透测试流程、工作流、报告生成、经验沉淀、案例库、四阶段闭环、侦察阶段、测试阶段、报告阶段、闭环阶段、项目启动、项目归档、红队规则、攻防演练、报告模板、漏洞报告、渗透测试报告。
agent_created: true
---

# red-team-workflow · 红队工作流编排 Skill

> 红队主编排器与标准工作流总入口。定义标准作业流程，编排各 Skill 模块协同执行。

---

## 一、触发场景

本 Skill 在以下场景自动触发：

1. 用户启动一个新的渗透测试项目
2. 用户要求生成渗透测试报告或漏洞报告
3. 用户要求进行经验沉淀或查询历史案例
4. 用户提到"四阶段闭环"、"侦察阶段"、"测试阶段"等工作流关键词
5. 用户要求查看攻防演练规则或报告编写规范

---

## 二、标准四阶段闭环流程

### Phase 1：侦察阶段（Recon）

```
目标：全面收集目标资产与防御态势

执行模块：red-team-recon

Step 1：被动信息收集
  - 子域名枚举（subfinder / OneForAll / amass）
  - 空间搜索（FOFA / Hunter / Shodan）
  - WHOIS / DNS 记录分析
  - 企业工商信息（天眼查 / 企查查）

Step 2：指纹识别
  - Web 服务器 / CMS / 中间件识别
  - 前端框架识别（Vue / React / Angular）
  - Favicon Hash 计算 → FOFA 关联资产
  - JS 文件敏感信息提取（LinkFinder / SecretFinder）

Step 3：主动信息收集
  - 端口扫描（nmap / masscan）【限频：每次最多扫描 100 端口】
  - 目录扫描（dirsearch / gobuster / feroxbuster）
  - WAF 识别（wafw00f / 手工）
  - API 端点提取（JS 逆向 / Swagger 文档）

Step 4：前端逆向预备
  - 定位核心登录组件
  - 识别加密开关（password_is_encrypted）
  - 逆向密码加密算法（DES-ECB-PKCS7）
  - 逆向响应解密算法（CryptoJS.MD5 密钥派生）

归档路径：work-space/[目标]/recon/
```

### Phase 2：测试阶段（Testing）

```
目标：发现并验证漏洞，获取初始立足点

执行模块：red-team-web + red-team-src + red-team-frontend-reverse

Step 1：Web 漏洞利用
  - SQL 注入（sqli-tester）
  - 文件上传漏洞
  - 反序列化漏洞（Shiro / Fastjson / WebLogic）
  - SSRF（云元数据窃取 / Redis 利用）
  - XXE（Blind XXE / 文件读取）
  - 逻辑漏洞（越权 / 支付绕过 / 验证码绕过）

Step 2：API 安全测试
  - 水平越权（IDOR）
  - 垂直越权
  - 参数逻辑跳过
  - 敏感数据批量泄露

Step 3：弱口令与爆破
  - 默认口令检测
  - 加密上下文批量弱口令（本地加密 + curl.exe）
  - Kerberoasting（域环境）

Step 4：JS 逆向联动
  - BRE:前缀响应解密
  - loginCheckModel MFA 绕过
  - 加密上下文 SQL 时间盲注

归档路径：work-space/[目标]/findings/ + vulns/
```

### Phase 3：报告阶段（Reporting）

```
目标：产出标准化漏洞报告

执行模块：red-team-workflow（本 Skill）

Step 1：漏洞验证确认
  - POC 复现（截图 + 请求/响应包）
  - 影响范围评估
  - 修复建议编写

Step 2：报告生成
  - 使用报告模板（work-space/report-template/）
  - Markdown 格式初稿
  - Word/PDF 最终版

Step 3：附件整理
  - 漏洞利用截图
  - 流量包（PCAP）
  - 原始请求/响应（Burp 导出）

归档路径：work-space/[目标]/report/
```

### Phase 4：闭环阶段（Closure）

```
目标：经验沉淀与知识库更新

执行模块：red-team-workflow（本 Skill）

Step 1：反思文件归档
  - 成功路径记录
  - 失败尝试记录（避免重复）
  - 绕过技巧记录

Step 2：经验沉淀至 memory/
  - 按标签分类（01_waf / 02_java / 03_vue / ...）
  - JSONL 格式化
  - 单文件不超过 15KB（超限拆分）

Step 3：目标环境清理
  - 删除上传的 WebShell / 工具
  - 清理日志（参考 08_痕迹清理与反溯源/）
  - 恢复被修改的系统文件

归档路径：memory/ + archive/
```

---

## 三、红队红线守则（强制执行）

### 3.1 核心铁律

```
[铁律1] WAF 评估优先制
  └── 先摸清防护边界（wafw00f / 手工测试）
      强 WAF 严禁盲目大流量扫描（易触发封禁）

[铁律2] 功能探索优于测试
  └── 严禁无序盲打
      必须先遍历页面功能与业务蓝图（画流程图）

[铁律3] 全生命周期状态维持
  └── Cookie / Token 认证凭据必须全程挂载
      Burp Suite 必须开启"Persist Cookies"选项

[铁律4] 漏洞发散思维
  └── 严禁孤立看待低危漏洞
      必须实现全漏洞链条的动态组合：
        SQL 注入 → 读取密码 → 登录后台 → getshell
        越权 → 获取管理员账号 → 重置密码 → 登录

[铁律5] 接口安全底线
  └── 登录验证接口严格禁止执行无脑的账号密码暴力破解
      必须先测试：
        (1) 是否存在弱口令（Top10）
        (2) 是否受验证码保护
        (3) 账号锁定策略（触发阈值）

[铁律6] 调用守则
  └── 禁止越过标准化 Skill 直接使用原始 curl 发起攻击
      必须使用：
        curl.exe（打包版本，带 User-Agent 伪装）
        或调用集成了 MCP 协议的 Skill 模块
```

### 3.2 限频阻断策略

```bash
# 自动化循环测试任务强制规范：
#   循环 10 次后 → 强制间隔休眠 60 秒

# Python 实现模板
import time, subprocess

COUNT = 0
for pwd in TOP100_PASSWORDS:
    enc_pwd = encrypt_password("admin", pwd)
    cmd = build_curl_command("admin", enc_pwd)
    result = subprocess.run(cmd, capture_output=True, text=True)
    COUNT += 1
    if COUNT % 10 == 0:
        print(f"[*] 已测试 {COUNT} 次，休眠 60 秒对抗防刷...")
        time.sleep(60)
```

---

## 四、工作空间管理

### 4.1 标准目录结构

| 标准绝对路径 | 技术用途描述 | 复盘及清理规范 |
| --- | --- | --- |
| `D:\PTS\work-space\tmp\` | 临时测试脚手架、Burp 临时导出包、临时爆破字典 | 每次单兵作战/循环任务结束后立即彻底清空 |
| `D:\PTS\work-space\tmp\memory\` | 阶段性实战中淬炼出的高价值技巧、绕过 WAF 的奇技 | 经过 JSONL 格式化、分层分类后并入主 `memory` 库 |
| `D:\PTS\work-space\[目标IP或域名]\` | 存放当前目标特定的扫描结果、POC 验证流量、存活指纹 | 渗透最终报告的底层原始支撑数据，作为附件留存 |
| `D:\PTS\work-space\report-template\` | 漏洞报告模板、标准的 Markdown 渗透测试总结报告样式 | 保持只读，禁止污染 |

### 4.2 目标管理

```
target.txt 格式（每行一个目标）：
  target1.com
  target2.com
  1.2.3.4
  1.2.3.0/24

自动化读取模板：
  for target in $(cat target.txt); do
    echo "[*] 正在处理目标: $target"
    # 调用 fingerprint-finder
    # 调用 js-reverse-mcp
    # ...
  done
```

---

## 五、知识库管理（memory/）

### 5.1 写入与查询时机

```
强制写入时机（必须执行）：
  - 每次渗透测试项目彻底结束后
  - 循环自动化任务阶段性单次结束后
  - 发现新的 WAF 绕过技巧
  - 发现新的 0day/1day 利用方式
  - 失败案例（记录失败原因，避免重复）

强制查询时机（必须执行）：
  - 项目启动前（查询相似目标的历史经验）
  - 遭遇测试瓶颈（如全盘不出网、无凭据）
  - 需要选择提权 EXP 时（查询已知补丁情况）
```

### 5.2 标签分类标准体系

| 标签 | 说明 | 示例 |
|------|------|------|
| `01_waf` | WAF 识别与绕过技巧 | `01_waf_Cloudflare_bypass` |
| `02_java` | Java 应用/中间件漏洞 | `02_java_WebLogic_CVE-2020-14882` |
| `03_vue` | Vue 前端框架逆向与漏洞 | `03_vue_encrypt_bypass` |
| `04_cms` | CMS 识别与利用 | `04_cms_WordPress_plugin_RCE` |
| `05_cloud` | 云安全/云元数据 | `05_cloud_AWS_IMDS_v1` |
| `06_vuln` | 通用漏洞类型 | `06_vuln_SQLi_blind_time` |
| `07_auth` | 认证/授权/加密绕过 | `07_auth_MFA_bypass_loginCheckModel` |
| `08_logic` | 业务逻辑漏洞 | `08_logic_IDOR_massive_leak` |
| `09_misc` | 杂项技巧 | `09_misc_Windows_event_log_clear` |

### 5.3 格式规范（Front-matter）

```markdown
---
标签: "07_auth"
场景: "Vue前端DES-ECB-PKCS7密码加密绕过"
日期: "2026-06-15"
目标: "某企业内部管理系统"
组件: "pentest-workflow, js-reverse-mcp, api-tester"
---

# 漏洞详情

## 发现过程
...

## POC
...

## 修复建议
...
```

---

## 六、Skill 协同矩阵

### 6.1 标准打点工作流

```
启动 → red-team-recon（信息收集 + 指纹识别）
  ↓
确认技术栈（Vue/Java/PHP）
  ↓
red-team-frontend-reverse（前端逆向）
  ├── 定位加密开关
  ├── 逆向密码加密算法
  └── 逆向响应解密算法
  ↓
red-team-web（API 安全测试 + SQL 注入测试）
  ├── 越权检测
  └── 参数逻辑跳过
  ↓
red-team-src（SRC 漏洞挖掘）
  ├── 微信小程序漏洞
  └── 短信验证码绕过
  ↓
获取初始立足点（WebShell / 反弹 Shell）
  ↓
red-team-internal（主机信息收集 + 提权 + 内网渗透）
  ↓
red-team-post-exploitation（权限维持 + 免杀 + 痕迹清理）
  ↓
red-team-workflow（报告生成 + 经验沉淀）
```

### 6.2 模块调用速查

| 场景 | 调用模块 | 输出 |
|------|----------|--------|
| 未知目标初次接触 | `red-team-recon` | 技术栈报告 |
| 发现登录口，疑似加密 | `red-team-frontend-reverse` | 加密算法 + 密钥 |
| 发现 API 接口 | `red-team-web` | 越权漏洞列表 |
| 发现参数注入点 | `red-team-web` | SQL 注入 POC |
| 获取 WebShell | `red-team-internal` | 系统权限 |
| 进入内网 | `red-team-internal` | 域控权限 |
| 需要免杀 Payload | `red-team-post-exploitation` | 免杀 Shellcode/Loader |
| 需要维持权限 | `red-team-post-exploitation` | 后门部署方案 |
| 测试结束清理 | `red-team-post-exploitation` | 清理脚本 |
| 生成报告 | `red-team-workflow` | 完整报告 |

---

## 七、参考资料

本 Skill 的详细技术细节存储在 `references/` 目录：

| 文件 | 内容 |
|------|------|
| `references/01_红队工作流编排细则.md` | 四阶段闭环/红队红线六铁律/Skill 协同矩阵 |
| `references/01_实战工作空间管理细则.md` | 目录规范/目标管理/报告模板 |
| `references/01_知识库管理细则.md` | 录入规范/标签体系/JSONL 格式约束 |
| `references/01_实战案例库.md` | 麦当劳/上海交大/百度系产品实战案例 |
| `references/00_总纲_红队攻防知识体系.md` | 完整知识体系总纲 |
| `references/渗透技能.md` | 笔记文件 |
| `references/漏洞报告模板.md` | 漏洞报告模板 |
| `references/渗透测试综合报告模板.md` | 综合报告模板 |

---

**版本**：v1.0
**最后更新**：2026-06-15
**状态**：✅ 已完成
