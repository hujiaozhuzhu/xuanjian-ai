---
name: portscan-retest-doc
description: 把端口扫描结果（无影 TscanPlus / fscan / nmap / IPScan
  导出）整理成中文"手工漏洞复测技术文档"，含每个端口的危险研判、协议指纹方法、复现步骤、判定标准与整改建议。触发词：端口扫描结果看危险端口、端口复测文档、手工复测技术文档、这个端口是什么服务、OPSMESSAGING/未知端口识别、TscanPlus
  报告整理。
agent_created: true
---

# 端口资产手工漏洞复测技术文档

## 适用场景
拿到一份端口扫描结果（常见来源：无影 TscanPlus 的 IpScan 模块、fscan、nmap、在线端口扫描导出），需要：
1. 判断哪些端口"危险"、按处置优先级排序；
2. 写一份工程师能照着执行的**手工复测技术文档**（每端口：研判 → 指纹 → 复现步骤 → 判定 → 整改）。

## 执行流程
```bash
# 1) 先看清导出结构（不同工具差别大）
python -c 探查：去 style/script → 取纯文本行 → 找表格列（Host/Port/Protocol/Banner/Title）
# 2) 生成文档
python scripts/gen_ipscan_doc.py "<输出目录>"
```
脚本内 `PORTS`（端口清单）与 `ITEMS`（复测章节）是全部数据源，改为实际扫描结果即可复用；
`ITEMS` 每项结构：`id, port, title, level, cve, summary, steps[(标题,命令,判定要点)], judge, fix`。

## 端口研判经验（决定优先级）
| 端口/服务 | 判危险的依据 |
|---|---|
| 21 FTP | 明文 + 匿名 + 弱口令；版本老则查 CVE（vsftpd：2.3.4 笑脸后门、3.0.2→CVE-2015-1419、<3.0.3→CVE-2021-3618 ALPACA 需 MITM 条件，勿夸大定级） |
| 22 SSH | 先看 banner 是否为标准 `SSH-2.0-OpenSSH_x.x`；非标准 banner（如时间/源 IP 限制提示）说明存在访问策略，必须多时段 + 多源 IP 对照复测 |
| 23 Telnet | 明文，可直接 tcpdump 举证 |
| 445/139 SMB | 签名是否强制、空会话、中继链条 |
| 161 SNMP / 69 TFTP | 默认团体名、无认证文件读写 |
| 8090 等 http-alt | 按 Web 资产处理，重点查未授权端点（actuator/swagger/druid/后台）与默认口令 |
| 未知端口 | **未知即风险**：先协议指纹（HTTP/RTSP/TLS/MQTT/私有），再做业务归属确认（ss -lntp / lsof），无主即关闭 |

## 关键认知：扫描器显示的"服务名"往往是端口静态映射
- **8090 = OPSMESSAGING**：IANA 注册表中 8090/tcp 服务名为 opsmessaging，注释 "Vehicle to station messaging"（车到站消息服务）。
  nmap 与多数扫描器按端口名静态映射显示它，**不代表实际协议**。8090 同时是 http-alt 事实标准（Confluence 默认端口、Matrix、自建后台）。
  "扫描显示车载端口 + 实际是 Web 服务器"两者不矛盾，须用协议探测二选一。
- 同理，看到 `jamlink`(8091)、`cbt`(7777) 等罕见服务名时，先怀疑是端口映射而非真实协议。
- **判定方法**：`curl -i` / `printf "GET / HTTP/1.0\r\n\r\n" | nc` / `openssl s_client` / `mosquitto_sub -t "#"` 逐个试，看谁回有效响应。

## 附带脚本：CVE 专项检测脚本
`scripts/vsftpd_cve_2015_1419_check.py` —— vsftpd CVE-2015-1419 检测脚本（纯标准库，Python 3）。

```bash
python vsftpd_cve_2015_1419_check.py -t <IP> [-p 21] [-u user -P pass] [--tls] [--wordlist-file f] [--json out.json] [-v]
python vsftpd_cve_2015_1419_check.py --local      # 本机核查：读 vsftpd.conf + 包版本比对
```

关键实现经验（写其他 CVE 检测脚本时同样适用）：
- **版本号不足以定级**：SUSE 全系在 3.0.2 上打了后向移植补丁（SLES12=3.0.2-18.1、SP1=24.1、SP2=31.1、SP3=39.1、
  openSUSE13.1=3.0.2-10.12.1、13.2=3.0.2-14.9.1），必须看发行版包版本或 changelog。
- **行为验证才是判定依据**：deny_file 官方明确说明"不能用于访问控制、仅隐藏列表"，因此判定口径是
  「文件不在 LIST/NLST 输出中，却能被 SIZE/RETR 读到」= 访问控制被绕过。
- **FTP 协议时序坑（必踩）**：服务端在 150 之后还会补发一条 226；读数据时若不把它从控制连接读掉，
  后续所有命令的响应会**错位一格**，表现为"第一次 LIST 成功、之后全部失败"。
  → `transfer()` 必须在数据读完后再 `_read_response()` 一次取尾包。
- **自测方法**：用 pyftpdlib 起真实 FTP（可伪装 banner 为 "(vsFTPd 3.0.2)"），
  再 patch `AbstractedFS.listdir` 剔除某个文件名，即可精确模拟 deny_file 隐藏场景；
  注意 Windows 上 `SO_REUSEADDR` 允许多个进程绑同一端口，残留实例会让调试现象完全错乱，测试前务必确认只有一个实例。
- 判定分级：CONFIRMED / LIKELY / POTENTIALLY / NOT_VULNERABLE / INCONCLUSIVE，每级写清证据。

## 文档质量红线
- 每个端口必须有**协议确权步骤**（先证明它是什么，再谈漏洞）。
- 命令必须可直接复制（Kali 为主、Windows 为辅），爆破类标注 `-t` 并发上限与间隔。
- 每台目标都要写**授权前置声明**：境外资产 / 车联网生产链路（禁止直接发布订阅测试）/ RCE 类只给检测脚本。
- 判定标准写成"什么结果=不通过"，避免主观。
- 给出优先级（P0 24h / P1 一周 / P2 一月）与长效机制。

## 常用复测命令速记
| 目的 | 命令 |
|---|---|
| 协议确权 | `printf "GET / HTTP/1.0\r\n\r\n" \| nc -w 3 <IP> <PORT> \| head` |
| 原始字节 | `nc -v -w 3 <IP> <PORT> \| xxd \| head -20` |
| RTSP 探测 | `printf "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n" \| nc -w 3 <IP> <PORT>` |
| TLS 探测 | `openssl s_client -connect <IP>:<PORT>` |
| MQTT 匿名订阅 | `mosquitto_sub -h <IP> -p <PORT> -t "#" -v -d` |
| Web 指纹 | `whatweb -v http://<IP>:<PORT>/` 、`nmap -sV --version-all -p <PORT>` |
| 目录枚举 | `feroxbuster -u http://<IP>:<PORT> -w common.txt -x php,json,html` |
| 进程归属 | `ss -lntp \| grep <PORT>` 、`lsof -i :<PORT>` |
