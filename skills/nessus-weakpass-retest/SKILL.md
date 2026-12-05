---
name: nessus-weakpass-retest
description: 从 Tenable Nessus / 绿盟 RSAS 等漏扫 HTML 报告中统计弱口令与身份认证类风险，并重写为"漏洞 +
  手工复测方式"的复测报告（HTML + Excel 记录表）。触发词：Nessus
  报告统计弱口令、漏扫报告重写、弱口令复测报告、手工验证方式、复测记录表、漏洞加复测步骤。
agent_created: true
---

# 弱口令专项复测报告生成

## 适用场景
拿到一份漏扫器 HTML 报告（Nessus "Vulnerabilities by Host"、RSAS 导出等），需要：
1. 统计其中**弱口令 / 身份认证类**风险项与涉及主机；
2. 重写成可交付的报告：**每条漏洞 + 手工复测命令 + 判定标准 + 整改建议**；
3. 附带一份 Excel 记录表，供现场逐台人工验证并留痕。

## 关键认知（务必先确认）
- 漏扫器若未提供登录凭据（Nessus 插件 **110723** "No Credentials Provided"），报告中**不会有"已确认弱口令"条目**。
  扫描器只能证明"服务端接受口令认证"，不能证明口令弱。
- 因此弱口令类风险的统计口径是**"可口令认证攻击面"**，必须在报告中显式说明"需人工复测确认"，避免交付后被质疑误报。
- 常用认证类插件：149334(SSH口令认证)、42263(Telnet)、10092(FTP)、185519(SNMP)、11819(TFTP)、71049(SSH弱MAC)、57608(SMB签名)、11422(默认安装页)。

## 执行流程

### 1. 提取主机-插件映射
```bash
python scripts/extract_nessus_hosts.py "<漏扫报告.html>" "<输出目录>"
```
产出 `hosts.json`（ip → 插件列表）、`ips.json`（风险编号 → IP 列表）、`plugin_counts.txt`（全量插件计数，用于人工核对）。

> 解析基于文本行顺序：主机块以"IP 行 + 5 个严重级别计数"开头，其后为"插件ID 行 + 插件名 行"。
> 若厂商报告结构不同（如 RSAS、OpenVAS），先用正则探一下 `<tr class="plugin-row">` 或 `<div class="section">`，再改 `parse()` 的块判定条件。
> **校验方式**：`plugin_counts.txt` 中各插件次数之和应与原报告表格行数一致（不含表头/说明行）。

### 2. 生成报告与记录表
```bash
python scripts/gen_weakpass_report.py "<数据目录(含hosts.json/ips.json)>" "<输出目录>" "<系统名>"
```
产出：
- `弱口令专项复测报告_<系统名>.html` —— 主报告（统计 KPI、逐条漏洞、复测命令带复制按钮、全量主机明细表、整改优先级）
- `弱口令复测记录表_<系统名>.xlsx` —— 4 个工作表：统计汇总 / 主机复测明细（含复测结果、复测人、时间、备注列）/ 复测命令速查 / 弱口令字典建议

### 3. 按需修改漏洞文案
`gen_weakpass_report.py` 中 `ITEMS` 列表即漏洞条目（编号、插件ID、名称、等级、CVSS、描述、危害、涉及主机、steps、judge、fix）。
新增条目按同样结构追加即可；`steps` 每项为 `(步骤标题, 命令, 判定要点)` 三元组。

### 4. 全量漏洞复现报告模式（不只是弱口令）
若需求是"把整份 Nessus 报告整理成中文报告 + 复现步骤"，改用另一条链路：
```bash
python scripts/parse_full.py "<漏扫报告.html>" "<输出目录>"     # 产出 full.json(含 severity/cvss) + plugin_summary.txt
python scripts/gen_full_report.py "<数据目录>" "<输出目录>" "<系统名>"
```
- `parse_full.py` 会同时从 `<tr class="plugin-row">` 提取 插件ID →(severity, cvss, name) 映射，再与主机块合并，
  产出 `full.json`（ip → [{pid,name,severity,cvss}]）与 `plugin_summary.txt`（按等级排序的全量插件清单）。
- `gen_full_report.py` 内 `CH`（chapter 列表）即报告章节：把**同类插件合并成一个章节**（如 OpenSSH 的 201194/187201/159491/159490/269984/234554 合并为 V2），
  比逐插件罗列更专业。章节字段：`cid, pids, title, level, cvss, cve, desc, impact, steps, fix, judge`。
- 信息类（Info）不要逐条展开，单独做一张"重点核查表"（服务暴露类：FTP/SNMP/TFTP/HTTP方法/HSTS/默认页等）。

## 报告质量红线（防守方交付标准）
- 每条漏洞必须区分**验证步骤（无害）**与**利用复现（需授权）**；RCE 类只给公开检测脚本，不给破坏性载荷。
- 版本类漏洞要提示"发行版后向移植补丁可能造成误判"，要求本地 `dpkg -l` / changelog 复核（Nessus 插件 39519/39520 即用于识别后向移植）。
- 不确定 CVE 编号时宁可写"官方安全公告"也不要编造编号。
- 每条漏洞必须给**可直接复制执行**的命令（含 Windows 与 Kali 两种环境）。
- 每条漏洞必须有**通过/不通过判定标准**，避免"复测人说了算"。
- 爆破类命令一律标注纪律：`-t 4` 以内、`-W 3` 以上间隔、`-f` 命中即停、需书面授权与变更窗口、先做认证方式确认再上字典。
- 主机明细表必须覆盖全部扫描主机（含无风险项的），并留复测结果列。
- 关联项（如 OpenSSH 版本漏洞）要写明"弱口令失守后即被直接利用"，合并处置，不要孤立呈现。

## 常用复测命令速记
| 目标 | 命令 |
|---|---|
| SSH 认证方式 | `nmap -sV -p 22 --script ssh-auth-methods,ssh2-enum-algos <IP>` |
| SSH 手工试口令 | `ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no root@<IP>` |
| SSH 弱口令 | `hydra -l root -P weakpass.txt -t 4 -W 5 -f ssh://<IP>` |
| Telnet 明文举证 | `tcpdump -i eth0 -A -s0 host <IP> and port 23` |
| FTP 匿名 | `nmap -sV -p 21 --script ftp-anon <IP>` |
| SNMP 团体名 | `nmap -sU -p 161 --script snmp-brute <IP>` / `snmpwalk -v2c -c public <IP>` |
| TFTP 文件 | `nmap -sU -p 69 --script tftp-enum <IP>` |
| SMB 签名 | `nmap -p 445 --script smb-security-mode <IP>` |
| 本地空口令 | `awk -F: '($2==""){print $1}' /etc/shadow` |
| 爆破痕迹 | `lastb \| head -20` |
