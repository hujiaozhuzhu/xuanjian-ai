---
name: phishing-email-report-builder
description: 解析 .eml 钓鱼邮件样本（头部/正文/链接/附件），做 DNS·SPF·DMARC 与域名基础设施核查，并按既有 Word
  模板版式生成《钓鱼邮件安全研判报告》。当用户提供 .eml/.msg 样本要求研判、溯源、出报告时使用。
agent_created: true
---

# 钓鱼邮件研判报告生成

面向 SOC / 溯源场景：把一封 `.eml` 样本变成一份结构完整、结论可验证的 Word 研判报告。

## 适用场景
- 用户给出 `.eml` / `.msg` 钓鱼样本 + 一份 Word 报告模板，要求"写一份研判报告"。
- 需要快速给出：手法定性、仿冒证据、认证体系缺陷、攻击链还原、IOC、处置建议。

## 步骤

### 1. 备份（强制，除非用户明说不用）
```bash
mkdir -p "<案件目录>/_backup_YYYYMMDD"
cp "<模板.docx>" "<案件目录>/_backup_YYYYMMDD/<模板名>_bak_YYYYMMDD.docx"
```
后续所有操作都在**模板副本**上进行，绝不改原模板。

### 2. 解析 EML
用 python（`email` 标准库）解析，注意解码 RFC2047 头部与 base64 正文：
```python
import email, email.policy
from email.header import decode_header, make_header
msg = email.message_from_bytes(open(path,'rb').read(), policy=email.policy.default)
body = msg.get_payload(decode=True).decode('utf-8','replace')  # 单部分
```
必须提取并记录：
- 头部全字段（逐个解码 `=?UTF-8?B?...?=`），特别关注 `From / To / Subject / Date / Message-ID`
- **缺失哪些头**（Received / Return-Path / DKIM-Signature / Authentication-Results 是否被裁剪）——这是重要取证点
- 正文所有 `href=` 与 CSS `url()` 外链
- 附件哈希（`sha256sum`）

### 3. 域名与认证体系核查
```bash
nslookup <域名>                 # A / CNAME，注意是否解析到内网私网IP
nslookup -type=MX <域>
nslookup -type=TXT <域>         # SPF
nslookup -type=TXT _dmarc.<域>  # DMARC，无输出 = 未部署
```
对 SPF 里的 `include:` 子域递归展开，画出**授权链**——判断是否存在"官方域授权第三方基础设施"的信任贯通。

### 4. 生成报告（套模板）
```python
import shutil, docx
from docx.oxml.ns import qn
shutil.copyfile(SRC, OUT)
d = docx.Document(OUT)

def _fill(p, text):
    runs = p._p.findall('.//' + qn('w:r'))
    if not runs: p.add_run(text); return
    first = True
    for r in runs:
        for t in r.findall(qn('w:t')):
            if first: t.text = text; first = False
            else: t.text = ''
    if first: p.add_run(text)

set_text = _fill                       # 段落替换
def set_cell(cell, text):              # 单元格替换
    _fill(cell.paragraphs[0], text)
    for extra in cell.paragraphs[1:]: _fill(extra, '')
```
**关键约束**：
- 先枚举文档流顺序（遍历 `d.element.body.iterchildren()` 区分 `w:p` / `w:tbl`），拿到段落索引与表格索引。
- **优先让内容适配模板的表格行数，不要增删行**——增删行易丢失边框/底纹格式。
- 替换文本必须遍历**嵌套 run**（`.//w:r`），只改 `p.runs[0]` 会导致文本重复（run 可能藏在 `w:hyperlink` 里）。
- 中文引号、破折号等直接写入即可；写脚本一律用 `Write` 工具落盘再执行，**不要用 bash heredoc**（中文/引号会触发 `unexpected EOF`）。

### 5. 报告章节映射（对应常见模板）
| 章节 | 内容 |
|---|---|
| 一、事件概述 | 时间、收件人、邮件主题、定性一句话 |
| 二、邮件头分析 | 表格：字段/值，含"缺失关键头"一行 |
| 三、钓鱼证据分析 | 3.1 仿冒（域名/账号名）3.2 链接与参数 3.3 社工手法 3.4 基础设施与信任链 |
| 四、攻击链路还原 | 表格：阶段/攻击动作/技术细节/安全影响（6 阶段） |
| 五、威胁等级评估 | 综合评分 + 影响范围 |
| 六、应急处置建议 | 立即(0-2h) / 短期(24h) / 长期(本周) + DMARC 加固 |
| 七、IOC 清单 | 表格：类型/值/说明 |
| 八、结论 | 核心研判结论（逐条可验证） |
| 附录 | 防钓鱼识别要点 |

## 研判纪律（重要）
- **区分硬证据与推断**：能 DNS 复核、能解密的写"确定"；需要日志交叉验证的标注"待核验"。
- **不简单归因**：例如 Message-ID 内嵌时间戳与 Date 头有偏差，可能是该邮件系统的固有特征，
  不宜单独作为"伪造"判据——先与同类样本比对再定性。
- **注意"通知类是真实功能"的可能**：如"陌生邮箱拦截通知"可能确为邮件系统原生功能，
  此时风险点是"通知诱导用户放行被拦截邮件"（拦截通知中继钓鱼），而非通知本身是伪造件。
- 无 DMARC 客观存在时明确写出"域级反伪造能力缺失"，并给出 `p=reject` 建议。

## 输出规范
- 成品同时放：工作目录（便于展示） + 案件目录（便于归档）。
- 报告署名沿用模板**原团队信息**，改动前先问用户。

## 已知坑
- `rm -rf` 前务必确认路径；临时脚本放 `_tmp/`，收尾删除。
- 新生成的 docx 若正文出现文字重复 → 就是 run 未清干净，回到步骤 4 的 `_fill`。
