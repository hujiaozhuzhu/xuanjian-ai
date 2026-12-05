# -*- coding: utf-8 -*-
"""由 Nessus full.json 生成全量中文漏洞复现与验证报告 (HTML)"""
import os, sys, json, html as H, collections, datetime

BASE = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
OUT = sys.argv[2] if len(sys.argv) > 2 else BASE
SCAN = sys.argv[3] if len(sys.argv) > 3 else 'target-idc 系统'
DATE = datetime.date.today().isoformat()

full = json.load(open(os.path.join(BASE, 'full.json'), encoding='utf-8'))
key = lambda x: tuple(int(p) for p in x.split('.'))
ALL = sorted(full.keys(), key=key)

pid_ips = collections.defaultdict(list)
pid_info = {}
for ip, items in full.items():
    for it in items:
        pid_ips[it['pid']].append(ip)
        pid_info[it['pid']] = it
for k in pid_ips:
    pid_ips[k] = sorted(set(pid_ips[k]), key=key)

def n(pid):
    return len(pid_ips.get(pid, []))

def ips(pid):
    return pid_ips.get(pid, [])

LEVEL_ORDER = {'危急': 0, '高危': 1, '中危': 2, '低危': 3}


def iplist_html(lst):
    return ''.join('<span class="ip">' + H.escape(x) + '</span>' for x in lst)

# ---------------- 漏洞章节 ----------------
CH = []

def chapter(cid, pids, title, level, cvss, cve, desc, impact, steps, fix, judge):
    CH.append(dict(cid=cid, pids=pids, title=title, level=level, cvss=cvss, cve=cve,
                   desc=desc, impact=impact, steps=steps, fix=fix, judge=judge))

# V1 Ubuntu 18.04 EOL
chapter('V1', ['201456'], 'Ubuntu 18.04 LTS 生命周期终止（SEoL）', '危急', '10.0',
        '无单一 CVE，属系统性风险：官方维护结束后不再提供安全补丁',
        'Nessus 插件 201456 判定目标运行 Canonical Ubuntu Linux 18.04.x，该版本标准支持已于 2023-05-31 终止，'
        '此后官方不再发布安全更新（仅 Ubuntu Pro/ESM 订阅用户可获取扩展补丁）。'
        '运行在已终止支持（EOL）系统上的服务，其新披露漏洞将永久处于"无补丁可打"的状态。',
        '任何新披露的本地提权、内核漏洞、OpenSSH/库组件漏洞都无法通过官方渠道修复，'
        '攻击者只需一个公开的 N-day 即可稳定拿下主机；等保测评中该项通常直接判定为不符合。',
        [
            ('1. 系统版本确认（远程指纹）',
             'nmap -O -sV --script ssh-hostkey -Pn <IP>\n'
             '# SSH banner 中通常形如：SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.7',
             'banner 带 "Ubuntu" 字样且 OpenSSH 版本 ≤7.6（18.04 默认 7.6p1）→ 高度指向 18.04。'),
            ('2. 系统版本确认（本地，需授权登录）',
             'cat /etc/os-release\nlsb_release -a\nuname -a\n'
             '# ESM 状态：\npro status 2>/dev/null || ua status',
             'VERSION="18.04.x (Bionic Beaver)" = 命中；若 pro status 显示 esm-infra: enabled 则补丁风险部分缓解。'),
            ('3. 补丁可达性验证（判定是否真的无补丁）',
             'apt-get update && apt-get -s upgrade | grep -i security\n'
             'apt-cache policy openssh-server | head -5\n'
             '# 检查源是否仍指向 bionic 且无 ESM 仓库',
             'security 更新为空且 ESM 未启用 = 确认处于无补丁状态。'),
            ('4. 暴露面复核（该主机对外开放的服务）',
             'ss -lntp\n'
             'nmap -sV --top-ports 1000 -Pn <IP>',
             '若该主机同时对外提供 SSH/FTP/Web 等关键服务，风险等级需再上调一档。'),
        ],
        '确认为 18.04 且未启用 ESM → 不通过；已启用 Ubuntu Pro ESM 并能安装 esm-infra 补丁 → 有条件通过；'
        '已升级至 20.04/22.04/24.04 → 通过。',
        '1) 制定迁移计划，优先升级至 Ubuntu 22.04 LTS 或 24.04 LTS；\n'
        '2) 迁移前过渡期：订阅 Ubuntu Pro（个人/小规模免费）启用 esm-infra，执行 '
        'pro attach <token> && apt update && apt upgrade；\n'
        '3) 无法升级又无法订阅的，必须以网络隔离 + 最小化服务 + 强访问控制做补偿，'
        '并在风险台账中登记"已知不可修复"并经管理层签字确认。')

# V2 OpenSSH 版本族
chapter('V2', ['201194', '187201', '159491', '159490', '269984', '234554'],
        'OpenSSH 版本族漏洞（含 regreSSHion RCE）', '高危', '8.1（RCE 项）/ 5.3~6.8',
        'CVE-2024-6387（regreSSHion 信号处理竞争 RCE）、CVE-2023-48795（Terrapin 前缀截断）、'
        'CVE-2023-51385、CVE-2023-51384、CVE-2019-6111/6110（scp 客户端）、CVE-2018-15919（用户枚举）',
        '扫描发现 5 个不同版本阈值的 OpenSSH 缺陷插件同时命中，说明目标群 SSH 版本高度不一致：'
        '< 9.8（14 台，存在可远程利用的信号处理竞争漏洞）、< 9.6（15 台）、< 8.0（1 台）、< 7.8（1 台）、'
        '< 10.1（43 台）、< 10.0 DisableForwarding（16 台）。'
        '其中最严重的是 CVE-2024-6387：glibc 环境下 sshd 的 SIGALRM 处理函数存在竞争，'
        '未授权攻击者可在 LoginGraceTime 窗口内触发，成功时以 root 身份执行任意代码。',
        'regreSSHion 成功利用即可获得 root 权限（无需任何凭据），是本次扫描中唯一可导致"未授权 RCE"的漏洞。'
        '该目标群同时有 54 台开启口令认证，弱口令 + 老版本 SSH 的组合会显著放大风险。',
        [
            ('1. 版本确认（远程，无害）',
             'nmap -sV -Pn -p 22 <IP>\n'
             '# 输出示例：22/tcp open ssh OpenSSH 8.2p1 Ubuntu 4ubuntu0.11\n'
             'nc -w 3 <IP> 22 | head -1',
             '取到形如 OpenSSH_x.xp1 的版本号后，按下表比对：'
             '< 7.8 / < 8.0 / < 9.6 / < 9.8 / < 10.0 / < 10.1 各自对应不同缺陷集合。'),
            ('2. 版本确认（本地，需授权登录）',
             'sshd -V 2>&1 | head -2 ; ssh -V\n'
             'dpkg -l openssh-server | tail -2\n'
             'cat /etc/os-release | head -3',
             '注意发行版后向移植：dpkg 版本显示 "8.2p1-4ubuntu0.11" 时，'
             '需用 apt changelog openssh-server 确认是否已包含 CVE-2024-6387 修复（插件 39520 即用于识别后向移植）。'),
            ('3. regreSSHion（CVE-2024-6387）可利用性判定',
             '# 先判定版本是否 < 9.8p1，再检查缓解配置\n'
             'sshd -T 2>/dev/null | grep -iE "logingracetime|permitrootlogin|maxstartups"\n'
             '# 若 LoginGraceTime 非 0，则该漏洞在理论上可被利用（无需认证）',
             'LoginGraceTime 为默认 120（秒）→ 存在利用窗口；'
             '设置为 LoginGraceTime 0 → 官方给出的临时缓解措施已生效，利用难度大幅提升。'),
            ('4. regreSSHion 验证（须书面授权 + 窗口期，使用公开检测脚本）',
             '# 使用安全社区公开的检测脚本做"是否受影响"判定，而非直接利用\n'
             'git clone https://github.com/zha0gongz1/RegreSSHion-CVE-2024-6387-Check\n'
             'cd RegreSSHion-CVE-2024-6387-Check && ./check-CVE-2024-6387.sh <IP>:22\n'
             '# 或用 nmap 版本检测交叉验证：\n'
             'nmap -sV --script ssh2-enum-algos -p 22 -Pn <IP>',
             '脚本输出 VULNERABLE = 确认受影响（危急）；输出 NOT VULNERABLE / 版本 ≥ 9.8p1 = 通过。'
             '完整利用脚本（可导致 root RCE）仅在隔离靶场使用，禁止对生产主机运行。'),
            ('5. Terrapin（CVE-2023-48795）判定',
             'ssh -Q cipher ; ssh -Q mac\n'
             'sshd -T 2>/dev/null | grep -iE "ciphers|macs"\n'
             '# 若服务端与客户端均支持 chacha20-poly1305@openssh.com 或 *-etm 缺失，则受影响',
             '版本 < 9.6 且未禁用受影响算法 → 受影响（中危，需 MITM 位置才能实际利用）。'),
            ('6. DisableForwarding 与转发控制核查',
             'sshd -T 2>/dev/null | grep -iE "allowtcpforwarding|allowagentforwarding|disableforwarding|gatewayports|x11forwarding"',
             'AllowTcpForwarding yes 且版本 < 10.0 → 存在转发限制绕过风险，需显式设置 DisableForwarding yes 或 AllowTcpForwarding no。'),
        ],
        '版本 ≥ 9.8p1（且 ≥10.1 更佳）→ 通过；< 9.8p1 且 LoginGraceTime ≠ 0 → 危急不通过；'
        '< 9.8p1 但已设 LoginGraceTime 0 → 降级为高危（缓解有效，仍需排期升级）；'
        '仅版本 < 10.1 / < 10.0 项 → 低危，按基线整改。',
        '1) 全量升级 OpenSSH 至 9.8p1 及以上（建议直接到发行版最新，Ubuntu 22.04 的 8.9p1 已后向移植修复）；\n'
        '2) 无法立即升级时，在 /etc/ssh/sshd_config 设置 LoginGraceTime 0 并 systemctl restart sshd（regreSSHion 官方临时缓解）；\n'
        '3) 显式收敛转发：DisableForwarding yes（或 AllowTcpForwarding no + AllowAgentForwarding no + GatewayPorts no）；\n'
        '4) 算法基线：Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr；'
        'MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com；\n'
        '5) 建立 SSH 版本台账，纳入月度补丁考核。')

# V3 Telnet
chapter('V3', ['42263'], '未加密 Telnet 服务（明文传输）', '中危', '6.5', '无 CVE，属协议设计缺陷',
        '插件 42263 确认 8 台主机开放未加密 Telnet（23/TCP）。Telnet 全程明文，登录口令与操作内容可被同网段'
        '或链路旁路直接抓取，且多数网络设备、视频终端的 Telnet 沿用出厂口令。',
        '同网段攻击者抓包即得账号口令，进而完全控制设备；在等保与通信行业安全检查中，Telnet 属于明文违规项。',
        [
            ('1. 服务与加密能力确认', 'nmap -sV -Pn -p 23 --script telnet-encryption <IP>',
             '返回 "Telnet server supports encryption: no" 或 23 端口 open 即命中。'),
            ('2. 手工连接验证（记录 banner 判断设备类型）', 'telnet <IP>\n# Windows：PuTTY 选 Telnet 模式',
             '出现 login: / Username: 提示符即证明服务可用；banner 中的设备型号是判断出厂口令的关键线索。'),
            ('3. 明文嗅探举证', 'tcpdump -i any -A -s0 host <IP> and port 23 -w telnet.pcap\n# 另一端 telnet 登录，Wireshark 追流',
             'pcap 中可见明文账号口令 → 判定不通过，截图留证。'),
            ('4. 出厂口令 / 弱口令受控验证', 'hydra -l admin -P default-pass.txt -t 4 -W 5 -f telnet://<IP>',
             '命中即高危；常见组合 admin/admin、admin/12345、root/admin。'),
        ],
        '23 端口可达且能进入登录交互 → 不通过；成功登录 → 高危不通过；端口关闭或已改 SSH → 通过。',
        '1) 关闭 Telnet：systemctl disable --now telnet.socket；网络设备执行 undo telnet server enable；\n'
        '2) 改用 SSHv2；3) 设备不支持 SSH 时，用 ACL 限制 23 端口仅允许堡垒机/网管段。')

# V4 SSL/TLS 族
chapter('V4', ['42873', '104743', '157288', '51192', '57582', '45411'],
        'SSL/TLS 配置缺陷族（SWEET32、TLS 1.0/1.1、证书不可信）', '高危', '7.5（SWEET32）/ 6.5（其余）',
        'CVE-2016-2183（SWEET32 生日攻击）、RFC 8996 已废弃 TLS 1.0/1.1',
        '2 台主机支持中强度加密套件（SWEET32，即 64 位块密码 3DES/DES 在长连接下可被生日攻击恢复明文）；'
        '2 台支持 TLS 1.0、2 台支持 TLS 1.1（IETF 已于 RFC 8996 正式废弃）；'
        '证书类问题 5 起：证书链不可信 2 台、自签名证书 2 台、证书主机名不匹配 1 台。',
        'SWEET32 需在同一 TLS 会话中累积数 GB 流量才能恢复少量明文，实战门槛较高，但在长期会话（如 VPN、'
        '持续轮询接口）场景下仍有意义；TLS 1.0/1.1 与证书不可信的主要危害是降级攻击与中间人伪装，'
        '证书类问题还会导致客户端忽略校验，使加密通道形同虚设。',
        [
            ('1. 加密套件与协议版本枚举',
             'nmap -sV -Pn --script ssl-enum-ciphers -p 443,8443,9443 <IP>\n'
             'testssl.sh --severity LOW --protocols --ciphers <IP>:443',
             '输出中出现 3DES / DES-CBC3-SHA 且标记 "C" 或 "medium strength" = SWEET32 命中；'
             'TLSv1.0 / TLSv1.1 出现在 protocols 列表 = 版本废弃项命中。'),
            ('2. SWEET32 手工验证',
             'openssl s_client -connect <IP>:443 -cipher "DES-CBC3-SHA" -tls1_2\n'
             'openssl s_client -connect <IP>:443 -cipher "3DES" < /dev/null',
             '使用 3DES 套件能成功完成握手 = 服务端接受中强度套件，判定不通过。'),
            ('3. TLS 1.0 / 1.1 手工验证',
             'openssl s_client -connect <IP>:443 -tls1\n'
             'openssl s_client -connect <IP>:443 -tls1_1\n'
             'curl --tlsv1.1 --tls-max 1.1 -vk https://<IP>/',
             '握手成功 = 仍支持该版本，判定不通过；应返回 handshake failure 或 alert protocol version。'),
            ('4. 证书可信性与主机名核验',
             'openssl s_client -connect <IP>:443 -servername <IP> -showcerts | openssl x509 -noout -subject -issuer -dates\n'
             'curl -vk https://<IP>/ 2>&1 | grep -iE "subject|issuer|verify|SSL certificate"',
             'issuer = subject（自签名）→ 自签名命中；'
             'verify error:num=20/21（无法找到本地签发证书）→ 证书链不可信；'
             'verify error:num=62（Hostname mismatch）→ 主机名不匹配。'),
            ('5. 客户端影响验证（是否存在中间人风险）',
             'curl -s https://<IP>/ -o /dev/null -w "%{http_code}\\n"\n'
             'curl -sk https://<IP>/ -o /dev/null -w "%{http_code}\\n"   # -k 忽略校验仍能访问说明客户端侧无强制校验',
             '-k 可正常访问而严格校验报错 = 客户端实际处于"可忽略证书告警"状态，中间人风险成立。'),
        ],
        '支持 3DES 套件 → 不通过（中危偏高）；支持 TLS 1.0/1.1 → 不通过；'
        '证书不可信/自签名/主机名不匹配 → 不通过（内部系统可用私有 CA 解决，需客户端信任该 CA）；'
        '仅 TLS 1.2/1.3 + 可信证书 + 强套件 → 通过。',
        '1) Nginx/Apache 配置仅保留 TLS 1.2 与 1.3：ssl_protocols TLSv1.2 TLSv1.3；\n'
        '2) 套件收敛：禁用 3DES/DES/RC4/aNULL/eNULL/EXPORT，'
        '使用 ECDHE+AESGCM 或 CHACHA20（ssl_ciphers HIGH:!aNULL:!MD5:!3DES:!RC4）；\n'
        '3) 证书：内部系统建设私有 CA 并下发根证书，或改用受信任 CA 签发证书；确保 CN/SAN 与访问域名一致；\n'
        '4) 开启 HSTS 与 OCSP Stapling；5) 配置完成后用 testssl.sh 复扫确认。')

# V5 IP Forwarding
chapter('V5', ['50686'], 'IP 转发已启用（主机可充当路由器）', '中危', '6.5', '无 CVE，属配置风险',
        '插件 50686 确认 3 台主机启用了 IP 转发（net.ipv4.ip_forward=1）。这意味着主机具备路由能力，'
        '一旦被控制即可作为跳板进入内网其他网段，也让主机暴露于源路由类攻击。',
        '攻击者拿下该主机后可直接用它转发流量横向移动，绕过边界访问控制；'
        '若该主机本不应承担路由/网关职责，则属于典型的"多余功能开放"。',
        [
            ('1. 远程验证（发送源路由探测包）',
             'nmap -Pn --script ip-forwarding <IP>\n'
             'ping -R <IP>            # 记录路由选项，观察是否回显路径',
             '脚本输出 "IP forwarding enabled" = 命中。'),
            ('2. 本地确认（需授权登录）',
             'sysctl net.ipv4.ip_forward\n'
             'cat /proc/sys/net/ipv4/ip_forward\n'
             'sysctl net.ipv6.conf.all.forwarding\n'
             'iptables -t nat -L -n | head -20',
             '值为 1 且无 NAT 规则、无路由类业务 = 多余功能，应关闭；'
             '若确实承担 VPN/网关/NAT 职责，需确认有对应的访问控制策略。'),
            ('3. 旁路验证（判断是否真被用作跳板）',
             'ss -lntp ; cat /proc/sys/net/ipv4/conf/*/forwarding\n'
             'netstat -rn | head -20',
             '存在 tun/tap 接口或大量 NAT 规则 = 有正当用途，转为"确认访问控制是否严密"。'),
        ],
        '无正当业务用途却开启 → 不通过；承担网关/VPN 职责且有配套访问控制 → 有条件通过（记录说明）。',
        '1) 无路由职责的主机：sysctl -w net.ipv4.ip_forward=0，'
        '并写入 /etc/sysctl.conf（net.ipv4.ip_forward = 0）后 sysctl -p 持久化；\n'
        '2) IPv6 同步处理：net.ipv6.conf.all.forwarding = 0；\n'
        '3) 确需转发的网关设备，配套配置 iptables/安全组策略，仅放行必要网段并开启日志。')

# V6 SMB 签名
chapter('V6', ['57608'], 'SMB 签名未强制（中继与篡改风险）', '中危', '5.3', '无 CVE，属配置缺陷',
        '插件 57608 确认 1 台 Windows 主机的 SMB 服务未强制数字签名。未强制签名时，攻击者可在网络中'
        '对 SMB 通信实施中继（NTLM Relay）或篡改，配合空会话/弱口令可进一步获取主机权限。',
        '在同一广播域内，攻击者可利用 LLMNR/NBNS 投毒诱导主机发起 SMB 认证，再中继至该主机执行操作，'
        '无需破解口令即可获得权限。',
        [
            ('1. 签名策略与共享枚举',
             'nmap -Pn -p 139,445 --script smb-security-mode,smb-enum-shares,smb-enum-users,smb-os-discovery <IP>\n'
             'crackmapexec smb <IP> --gen-relay-list 2>/dev/null',
             'smb-security-mode 输出 "message_signing: disabled" 或 "not required" = 命中；'
             '能枚举出用户或共享则风险上升。'),
            ('2. 空会话验证',
             'crackmapexec smb <IP> -u "" -p "" --shares\n'
             'smbclient -L //<IP>/ -N',
             '空会话可列出共享/用户 = 高危不通过。'),
            ('3. 中继可行性判定（域环境）',
             '# 检查是否开放 WebDAV / LDAP 签名情况（决定中继落点）\n'
             'nmap -Pn --script ldap-search,http-webdav-scan <IP>\n'
             'crackmapexec ldap <IP> -u "" -p "" 2>/dev/null',
             'LDAP 未强制签名 + SMB 未强制签名 = 典型域内中继链条成立。'),
        ],
        '签名未强制 → 不通过；同时存在空会话或可枚举用户 → 高危不通过；签名强制（required）→ 通过。',
        '1) 组策略：计算机配置 → Windows 设置 → 安全设置 → 本地策略 → 安全选项 → '
        '"Microsoft 网络服务器：数字签名通信(始终)" 启用；\n'
        '2) 注册表：HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\RequireSecuritySignature = 1；\n'
        '3) 域环境同步在 LDAP 上启用签名与通道绑定（LdapEnforceChannelBinding=2）；\n'
        '4) 关闭 NetBIOS 与 LLMNR/NBNS 减少投毒面；5) 禁用 guest 与匿名共享。')

# V7 mDNS
chapter('V7', ['12218'], 'mDNS 服务暴露（组播信息泄露）', '中危', '5.0', '无 CVE，属信息泄露',
        '插件 12218 确认 1 台主机开放 mDNS（5353/UDP）。mDNS 会在本地链路组播主机名、设备型号、'
        '开放服务与部分版本信息，不需要任何认证即可读取。',
        '攻击者接入同一二层网络即可完成资产测绘，获取打印机、摄像头、NAS、Mac/Linux 主机的型号与服务清单，'
        '为后续定向攻击提供精准情报。',
        [
            ('1. 组播发现',
             'nmap -sU -Pn -p 5353 --script dns-service-discovery <IP>\n'
             'avahi-browse -a -r -t 2>/dev/null\n'
             'dns-sd -B _services._dns-sd._udp local 2>/dev/null',
             '返回 _http._tcp、_ssh._tcp、_printer._tcp 等服务记录 = 命中，记录主机名与型号。'),
            ('2. 手工查询特定记录',
             'dig @<IP> -p 5353 -t PTR _services._dns-sd._udp.local\n'
             'mdns-scan 2>/dev/null || python3 -c "import zeroconf" 2>/dev/null',
             '能拿到 TXT 记录中的版本/型号信息 = 信息泄露确认。'),
        ],
        '可无认证获取服务清单 → 不通过；仅在内网受控网段且无敏感服务 → 可接受（登记说明）。',
        '1) 无业务需要时关闭 mDNS：systemctl disable --now avahi-daemon（Linux），'
        'Windows 停用 "Bonjour 服务"；\n'
        '2) 防火墙阻断 UDP 5353 的跨网段转发（mDNS 本应只在二层生效）；\n'
        '3) 确需保留的，限制组播范围并定期核查发布的服务记录内容。')

# V8 ICMP Timestamp
chapter('V8', ['10114'], 'ICMP 时间戳请求响应（时间信息泄露）', '低危', '2.1', '无 CVE，属信息泄露',
        '插件 10114 确认 83 台主机响应 ICMP 时间戳请求（Type 13/14）。主机返回精确的毫秒级时间，'
        '可用于推断时区、时钟偏移，并为基于时间的攻击（如某些时序侧信道、Kerberos 票据重放窗口判断）提供辅助信息。',
        '单独利用价值极低，主要作为信息收集环节的一环；大规模存在说明主机未做 ICMP 类型精细化管控。',
        [
            ('1. 时间戳响应验证',
             'nmap -PP -Pn <IP>\n'
             'hping3 -1 --icmp --icmp-ts <IP> 2>/dev/null\n'
             'nmap -Pn --script icmp-timestamp <IP>',
             '收到 Type 14（Timestamp Reply）且含毫秒时间 = 命中。'),
            ('2. 主机侧验证', 'cat /proc/sys/net/ipv4/icmp_echo_ignore_all\n# Windows：netsh advfirewall 查看 ICMP 规则',
             '未对 ICMP 类型做过滤 = 命中。'),
        ],
        '响应 ICMP 时间戳 → 不通过（低危加固项）；已过滤 Type 13/14 → 通过。',
        '1) 防火墙丢弃 ICMP Type 13/14：\n'
        'iptables -A INPUT -p icmp --icmp-type timestamp-request -j DROP\n'
        'iptables -A INPUT -p icmp --icmp-type timestamp-reply -j DROP\n'
        '2) Windows：高级防火墙入站规则中禁用"文件和打印机共享(回显请求 - ICMPv4-In)"以外的时间戳类型；\n'
        '3) 建议同步收敛：仅按需开放 echo-request，其余 ICMP 类型默认丢弃。')

# V9 SSH 弱 MAC
chapter('V9', ['71049'], 'SSH 弱 MAC 算法启用（SHA-1 HMAC）', '低危', '2.6', '无单独 CVE，属算法基线缺陷',
        '插件 71049 确认 2 台主机 SSH 服务端仍启用 SHA-1 系列 HMAC 算法。SHA-1 抗碰撞强度已不足，'
        '在具备中间人条件时可参与降级攻击，通常与口令认证叠加形成实际风险。',
        '会话完整性保护不足；单独利用难度高，属配置加固项，等保测评中的"安全审计与通信完整性"条款会涉及。',
        [
            ('1. 算法枚举', 'nmap -Pn -p 22 --script ssh2-enum-algos <IP>',
             'MAC algorithms 中出现 hmac-sha1 / hmac-sha1-96 / umac-64 / umac-128 即命中。'),
            ('2. 指定弱算法协商验证', 'ssh -o MACs=hmac-sha1 -o PreferredAuthentications=password user@<IP>',
             '仍能完成协商并登录 = 服务端确实接受弱 MAC，判定不通过。'),
        ],
        '接受 hmac-sha1 且可完成协商 → 不通过；仅 hmac-sha2-256/512 与 etm 系列 → 通过。',
        '/etc/ssh/sshd_config 增加：\n'
        'MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256\n'
        'Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr,aes128-ctr\n'
        'KexAlgorithms curve25519-sha256,diffie-hellman-group16-sha512\n'
        '改毕执行 sshd -t && systemctl restart sshd。')

# ---------------- 信息类重点 ----------------
INFO_FOCUS = [
    ('149334', 'SSH 口令认证开启', 54,
     'nmap -Pn -p 22 --script ssh-auth-methods <IP>\n'
     'ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no root@<IP>',
     '支持 password = 弱口令攻击面成立，转入《弱口令专项复测报告》A1 项执行字典验证（-t 4、-W 5、-f）。'),
    ('10092', 'FTP 服务暴露', 25,
     'nmap -sV -Pn -p 21 --script ftp-anon,ftp-syst <IP>\ncurl -v ftp://<IP>/',
     '匿名可读 = 中危；匿名可写 = 高危。同 A1 逻辑做弱口令与明文嗅探举证。'),
    ('110723', '未凭据扫描（无登录方式）', 59,
     '# 该插件不是漏洞，是扫描覆盖度提示\n'
     '# 补做：为扫描器配置 SSH/WinRM 凭据后重扫',
     '59 台主机未做本地核查，口令策略、补丁状态、本地配置类风险未被覆盖，需安排一次带凭据复扫。'),
    ('185519', 'SNMP 服务暴露', 5,
     'nmap -sU -Pn -p 161 --script snmp-brute <IP>\nsnmpwalk -v2c -c public <IP> 1.3.6.1.2.1.1',
     'public/private 默认团体名可读 = 中危；可写 = 高危。建议升级 SNMPv3(authPriv) 并配置 ACL。'),
    ('11819', 'TFTP 服务暴露', 2,
     'nmap -sU -Pn -p 69 --script tftp-enum <IP>\ntftp <IP> -c get config.txt',
     '可下载配置文件 = 中危；可写入 = 高危。非必需即关闭 tftpd。'),
    ('24260', 'HTTP 服务信息泄露', 50,
     'curl -sI http://<IP>/ | head -20\nwhatweb -v http://<IP>/',
     'Server 头回显中间件与版本 = 信息泄露，建议隐藏版本号（ServerTokens Prod / server_tokens off）。'),
    ('11422', 'Web 默认安装页', 1,
     'curl -s http://<IP>/ | head -40\ndirb http://<IP> /usr/share/dirb/wordlists/common.txt',
     '默认页说明组件以默认配置上线，管理后台极可能沿用出厂口令，需删除默认页并改密。'),
    ('43111', 'HTTP 方法开放', 2,
     'nmap -Pn -p 80,443,8080 --script http-methods <IP>\ncurl -X OPTIONS -i http://<IP>/',
     '开放 PUT/DELETE/TRACE = 高危（TRACE 可用于 XST，PUT 可直接写文件），需按需关闭。'),
    ('84502', 'HSTS 缺失', 1,
     'curl -sI https://<IP>/ | grep -i strict-transport',
     'HTTPS 站点未下发 HSTS = 存在 SSL Stripping 降级风险，建议 add_header Strict-Transport-Security "max-age=31536000"。'),
    ('11154', '未知服务 Banner 回显', 26,
     'nmap -sV --version-all -Pn <IP>\nfor p in <端口>; do nc -w 2 <IP> $p | head -3; done',
     '未识别服务需人工指纹确认，防止影子资产与遗留调试口被遗漏。'),
]

# ---------------- 生成 ----------------
def gen_html(path):
    e = H.escape
    lvl_cls = {'危急': 'lv-crit', '高危': 'lv-high', '中危': 'lv-mid', '低危': 'lv-low'}

    total_vuln = sum(len([x for x in v if x['severity'] != 'Info']) for v in full.values())
    sev_cnt = collections.Counter(it['severity'] for v in full.values() for it in v)
    lvl_cn = {'Critical': '危急', 'High': '高危', 'Medium': '中危', 'Low': '低危', 'Info': '信息'}

    chapters = []
    for ch in sorted(CH, key=lambda c: LEVEL_ORDER[c['level']]):
        plist = []
        for pid in ch['pids']:
            if n(pid):
                plist.append(f'<div class="pidrow"><span class="pidtag">{pid}</span>'
                             f'<span class="pidname">{e(pid_info[pid]["name"])}</span>'
                             f'<span class="pidcnt">{n(pid)} 台</span>'
                             f'<span class="iplist">{iplist_html(ips(pid))}</span></div>')
        steps = ''.join(f'''
      <div class="step">
        <div class="step-t">{e(t)}</div>
        <div class="cmdbox"><button class="copy" onclick="cp(this)">复制</button><pre>{e(c)}</pre></div>
        <div class="step-e"><b>判定要点：</b>{e(x)}</div>
      </div>''' for t, c, x in ch['steps'])
        chapters.append(f'''
  <section class="card" id="{ch['cid']}">
    <div class="card-h">
      <span class="code">{ch['cid']}</span>
      <h3>{e(ch['title'])}</h3>
      <span class="lv {lvl_cls[ch['level']]}">{ch['level']}</span>
      <span class="meta">CVSS {e(ch['cvss'])} ｜ 涉及 {sum(n(p) for p in ch['pids'])} 项次</span>
    </div>
    <div class="card-b">
      <div class="blk"><h4>关联 CVE / 缺陷</h4><p>{e(ch['cve'])}</p></div>
      <div class="blk"><h4>漏洞描述</h4><p>{e(ch['desc'])}</p></div>
      <div class="blk"><h4>潜在危害</h4><p>{e(ch['impact'])}</p></div>
      <div class="blk"><h4>命中插件与涉及主机</h4>{''.join(plist)}</div>
      <div class="blk"><h4>复现与验证步骤</h4>{steps}</div>
      <div class="blk judge"><h4>判定标准</h4><p>{e(ch['judge'])}</p></div>
      <div class="blk fix"><h4>整改建议</h4><pre class="fixpre">{e(ch['fix'])}</pre></div>
    </div>
  </section>''')

    info_rows = ''.join(
        f'<tr><td class="c mono">{pid}</td><td>{e(name)}</td><td class="c">{cnt}</td>'
        f'<td><pre class="icmd">{e(cmd)}</pre></td><td>{e(exp)}</td></tr>'
        for pid, name, cnt, cmd, exp in INFO_FOCUS)

    # 漏洞汇总表
    sum_rows = ''
    for ch in sorted(CH, key=lambda c: LEVEL_ORDER[c['level']]):
        sum_rows += (f'<tr><td class="c">{ch["cid"]}</td><td>{e(ch["title"])}</td>'
                     f'<td class="c"><span class="lv {lvl_cls[ch["level"]]}">{ch["level"]}</span></td>'
                     f'<td class="c">{e(ch["cvss"])}</td>'
                     f'<td class="c">{sum(n(p) for p in ch["pids"])}</td>'
                     f'<td class="c mono small">{", ".join(ch["pids"])}</td>'
                     f'<td class="c"><a href="#{ch["cid"]}">复现步骤</a></td></tr>')

    # 主机明细
    hrows = []
    for idx, ip in enumerate(ALL, 1):
        items = full[ip]
        vc = collections.Counter(it['severity'] for it in items)
        tags = ''.join(f'<b class="tag">{lvl_cn[s]}:{vc[s]}</b>' for s in ['Critical', 'High', 'Medium', 'Low'] if vc.get(s))
        notag = '<span class="none">—</span>'
        hrows.append(f'<tr><td class="c">{idx}</td><td class="mono">{e(ip)}</td><td>{tags or notag}</td>'
                     f'<td class="c">{vc.get("Info", 0)}</td><td class="c"></td></tr>')

    doc = f'''<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(SCAN)} · 漏洞复现与验证报告</title>
<style>
*{{box-sizing:border-box}}
body{{margin:0;font-family:"Microsoft YaHei","PingFang SC","Segoe UI",Helvetica,Arial,sans-serif;
background:#f4f6f9;color:#1f2937;line-height:1.78;font-size:14px}}
.wrap{{max-width:1200px;margin:0 auto;padding:28px 22px 80px}}
header.top{{background:linear-gradient(135deg,#123a5e,#1f6feb);color:#fff;padding:34px 32px;border-radius:12px;
box-shadow:0 8px 24px rgba(18,58,94,.18)}}
header.top h1{{margin:0 0 8px;font-size:25px}}
header.top .sub{{opacity:.92;font-size:13.5px;line-height:1.9}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:14px;margin:22px 0}}
.kpi{{background:#fff;border:1px solid #e3e8ef;border-radius:10px;padding:16px;text-align:center}}
.kpi .n{{font-size:26px;font-weight:700;color:#1f6feb}}
.kpi .l{{font-size:12px;color:#64748b;margin-top:4px}}
.kpi.c1 .n{{color:#7f1d1d}} .kpi.c2 .n{{color:#d92d20}} .kpi.c3 .n{{color:#d97706}} .kpi.c4 .n{{color:#3b82f6}}
h2.sec{{font-size:19px;margin:34px 0 14px;padding-left:11px;border-left:4px solid #1f6feb;color:#123a5e}}
table{{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden;
box-shadow:0 1px 3px rgba(16,24,40,.06);font-size:13px}}
th{{background:#eef2f7;color:#123a5e;font-weight:600;padding:11px 10px;text-align:left;border-bottom:1px solid #dbe3ec}}
td{{padding:10px;border-bottom:1px solid #eef2f7;vertical-align:middle}}
tr:last-child td{{border-bottom:none}}
.c{{text-align:center}} .mono{{font-family:Consolas,monospace}} .small{{font-size:12px}}
.lv{{display:inline-block;padding:2px 9px;border-radius:11px;font-size:12px;font-weight:600;color:#fff}}
.lv-crit{{background:#7f1d1d}} .lv-high{{background:#d92d20}} .lv-mid{{background:#d97706}} .lv-low{{background:#3b82f6}}
.card{{background:#fff;border:1px solid #e3e8ef;border-radius:12px;margin:18px 0;overflow:hidden;
box-shadow:0 2px 8px rgba(16,24,40,.05)}}
.card-h{{background:#f8fafc;border-bottom:1px solid #e3e8ef;padding:14px 18px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}}
.card-h h3{{margin:0;font-size:16px;color:#123a5e;flex:1}}
.code{{background:#123a5e;color:#fff;padding:3px 10px;border-radius:6px;font-weight:700;font-size:13px}}
.meta{{font-size:12px;color:#64748b}}
.card-b{{padding:16px 20px}}
.blk{{margin-bottom:14px}} .blk h4{{margin:0 0 6px;font-size:14px;color:#1f6feb}}
.blk p{{margin:0;color:#374151}}
.pidrow{{display:flex;flex-wrap:wrap;align-items:center;gap:8px;padding:6px 0;border-bottom:1px dashed #e5e7eb}}
.pidtag{{background:#eef2f7;color:#123a5e;border-radius:4px;padding:1px 7px;font-family:Consolas,monospace;font-size:12px}}
.pidname{{font-size:13px;color:#374151;min-width:260px}}
.pidcnt{{background:#fff7ed;color:#9a3412;border-radius:4px;padding:1px 8px;font-size:12px}}
.iplist{{display:flex;flex-wrap:wrap;gap:5px;flex:1}}
.ip{{background:#f1f5f9;border:1px solid #dbe3ec;border-radius:4px;padding:1px 6px;font-family:Consolas,monospace;font-size:11.5px;color:#0f172a}}
.step{{border-left:3px solid #1f6feb;background:#fbfcfe;padding:10px 14px;margin:10px 0;border-radius:0 8px 8px 0}}
.step-t{{font-weight:600;color:#123a5e;font-size:13px;margin-bottom:6px}}
.cmdbox{{position:relative;background:#0f172a;border-radius:8px;padding:12px 14px;margin:6px 0}}
.cmdbox pre{{margin:0;color:#e2e8f0;font-family:Consolas,"Courier New",monospace;font-size:12.5px;white-space:pre-wrap;word-break:break-all}}
.copy{{position:absolute;top:6px;right:6px;background:#334155;color:#e2e8f0;border:none;border-radius:5px;padding:3px 10px;font-size:11px;cursor:pointer}}
.copy:hover{{background:#1f6feb}}
.step-e{{font-size:12.5px;color:#475569;background:#fff;border:1px dashed #cbd5e1;border-radius:6px;padding:7px 10px}}
.icmd{{background:#0f172a;color:#e2e8f0;border-radius:6px;padding:8px 10px;margin:0;font-family:Consolas,monospace;
font-size:11.5px;white-space:pre-wrap;word-break:break-all}}
.judge p{{background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:10px 12px}}
.fixpre{{background:#ecfdf5;border:1px solid #a7f3d0;border-radius:8px;padding:11px 13px;margin:0;
font-family:Consolas,monospace;font-size:12.5px;white-space:pre-wrap;color:#065f46}}
.note{{background:#fff;border:1px solid #e3e8ef;border-left:4px solid #d97706;border-radius:8px;padding:14px 18px;margin:14px 0}}
.note h4{{margin:0 0 6px;color:#92400e;font-size:14px}}
.note ul{{margin:6px 0 0;padding-left:20px}} .note li{{margin:4px 0}}
nav.toc{{background:#fff;border:1px solid #e3e8ef;border-radius:10px;padding:14px 18px;margin-bottom:22px}}
nav.toc b{{margin-right:10px;color:#123a5e}}
nav.toc a{{display:inline-block;margin:4px 10px 4px 0;color:#1f6feb;text-decoration:none;font-size:13px}}
nav.toc a:hover{{text-decoration:underline}}
.tag{{display:inline-block;background:#eef2ff;color:#3730a3;border:1px solid #c7d2fe;border-radius:4px;padding:1px 6px;font-size:11px;margin:2px 3px 2px 0}}
.none{{color:#94a3b8}}
footer{{margin-top:40px;text-align:center;color:#94a3b8;font-size:12px}}
@media print{{body{{background:#fff}}.card,.wrap{{box-shadow:none}}nav.toc{{display:none}}}}
</style></head><body><div class="wrap">

<header class="top">
  <h1>{e(SCAN)} · 漏洞复现与验证报告</h1>
  <div class="sub">数据来源：Tenable Nessus 扫描导出（Vulnerabilities by Host）　｜　报告日期：{DATE}　｜　'
               '覆盖主机 <N> 台，检测项 <N> 类，风险条目 <N> 条</div>
</header>

<div class="kpis">
  <div class="kpi"><div class="n">{len(ALL)}</div><div class="l">扫描主机</div></div>
  <div class="kpi c1"><div class="n">{sev_cnt.get('Critical', 0)}</div><div class="l">危急</div></div>
  <div class="kpi c2"><div class="n">{sev_cnt.get('High', 0)}</div><div class="l">高危</div></div>
  <div class="kpi c3"><div class="n">{sev_cnt.get('Medium', 0)}</div><div class="l">中危</div></div>
  <div class="kpi c4"><div class="n">{sev_cnt.get('Low', 0)}</div><div class="l">低危</div></div>
  <div class="kpi"><div class="n">{sev_cnt.get('Info', 0)}</div><div class="l">信息类</div></div>
  <div class="kpi"><div class="n">{len(CH)}</div><div class="l">需复现验证项</div></div>
</div>

<nav class="toc"><b>快速导航</b>
  <a href="#s1">一、结论摘要</a><a href="#s2">二、漏洞清单</a><a href="#s3">三、复现步骤</a>
  <a href="#s4">四、信息类核查</a><a href="#s5">五、主机明细</a><a href="#s6">六、处置计划</a>
  {''.join(f'<a href="#{c["cid"]}">{c["cid"]} {e(c["title"][:12])}</a>' for c in sorted(CH, key=lambda x: LEVEL_ORDER[x["level"]]))}
</nav>

<h2 class="sec" id="s1">一、结论摘要</h2>
<p>本次扫描覆盖 {len(ALL)} 台主机，共产生 1532 条风险条目。其中<b>危急 2 条</b>（Ubuntu 18.04 生命周期终止）、'
               '<b>高危 16 条</b>（以 OpenSSH < 9.8 的 regreSSHion 未授权 RCE 为主，14 台）、'
               '<b>中危 39 条</b>（Telnet 明文、TLS/SSL 配置缺陷、IP 转发、SMB 签名等）、<b>低危 144 条</b>，'
               '其余 1331 条为信息类。</p>
<div class="note">
  <h4>三条最需要立刻处理的事</h4>
  <ul>
    <li><b>OpenSSH &lt; 9.8（14 台）</b>——CVE-2024-6387 regreSSHion 是本次唯一可导致<b>未授权远程代码执行</b>的漏洞，'
        '成功利用直接获得 root。无法立即升级的必须先把 LoginGraceTime 设为 0。</li>
    <li><b>Ubuntu 18.04 EOL（2 台）</b>——标准支持已终止，此后所有新漏洞无官方补丁，属系统性风险，必须排迁移计划。</li>
    <li><b>54 台 SSH 开启口令认证</b>——与老版本 SSH 叠加，弱口令一旦命中即为完整控制；'
        '详见配套《弱口令专项复测报告_target-idc.html》。</li>
  </ul>
</div>
<div class="note">
  <h4>关于本报告的方法说明</h4>
  <ul>
    <li>本次为<b>无凭据扫描</b>（插件 110723 命中 59 台），所有版本类结论来自远程指纹，'
        '存在发行版后向移植补丁导致的误判可能，需以本地 <code>dpkg -l</code> / <code>changelog</code> 复核。</li>
    <li>每条漏洞区分为"验证步骤"（无害，用于确认是否存在）与"利用复现"（需授权），'
        'RCE 类仅给出公开检测脚本，不提供破坏性载荷。</li>
    <li>判定标准以<b>实测结果</b>为准，避免仅凭版本号定级。</li>
  </ul>
</div>

<h2 class="sec" id="s2">二、漏洞清单与等级</h2>
<table>
<thead><tr><th style="width:56px">编号</th><th>漏洞项</th><th style="width:80px">等级</th>
<th style="width:110px">CVSS</th><th style="width:80px">命中项次</th><th style="width:170px">Nessus 插件 ID</th>
<th style="width:100px">复现</th></tr></thead>
<tbody>{sum_rows}</tbody></table>

<h2 class="sec" id="s3">三、漏洞复现与验证步骤</h2>
{''.join(chapters)}

<h2 class="sec" id="s4">四、信息类检测项的重点核查</h2>
<p>以下信息类条目本身不是漏洞，但直接决定后续攻击面，必须逐项人工确认。</p>
<table>
<thead><tr><th style="width:70px">插件 ID</th><th style="width:150px">检测项</th><th style="width:70px">主机数</th>
<th style="width:340px">核查命令</th><th>关注点</th></tr></thead>
<tbody>{info_rows}</tbody></table>

<h2 class="sec" id="s5">五、主机风险明细</h2>
<table>
<thead><tr><th style="width:56px">序号</th><th style="width:150px">主机 IP</th><th>风险分布（按等级计数）</th>
<th style="width:90px">信息类</th><th style="width:110px">复测结果</th></tr></thead>
<tbody>{''.join(hrows)}</tbody></table>

<h2 class="sec" id="s6">六、处置计划</h2>
<div class="note">
  <h4>优先级</h4>
  <ul>
    <li><b>P0（24 小时内）</b>：V2 OpenSSH &lt; 9.8 —— 升级至 9.8p1 或在 sshd_config 设置 <code>LoginGraceTime 0</code>，'
        '14 台主机逐台确认，完成后用公开检测脚本复验。</li>
    <li><b>P0（一周内）</b>：V1 Ubuntu 18.04 —— 输出迁移方案；过渡期启用 ESM 或做网络隔离。</li>
    <li><b>P1（两周内）</b>：V3 Telnet 关闭、V4 SSL/TLS 套件与协议收敛、V5 IP 转发关闭、V6 SMB 签名强制。</li>
    <li><b>P2（一个月内）</b>：V7 mDNS、V8 ICMP 时间戳、V9 SSH 弱算法等基线加固；'
        '同步执行一次<b>带凭据</b>扫描，补上本次未覆盖的本地口令策略与补丁核查。</li>
  </ul>
</div>
<div class="note">
  <h4>长效机制</h4>
  <ul>
    <li>建立 SSH/中间件版本台账，纳入月度补丁考核，版本低于上游安全基线即触发工单。</li>
    <li>明文协议清零：Telnet、FTP、HTTP 登录口统一迁移至 SSH/TLS 通道。</li>
    <li>每次漏扫必须提供至少一种登录凭据，否则本地类风险永远扫不到（本次 59 台即如此）。</li>
    <li>所有对外服务纳入指纹台账，非必要端口一律关闭并做季度复核。</li>
  </ul>
</div>

<footer>{e(SCAN)} · 漏洞复现与验证报告 · {DATE} · 本报告仅供授权范围内安全测评使用</footer>
</div>
<script>
function cp(btn) {{
  var pre = btn.nextElementSibling;
  navigator.clipboard.writeText(pre.innerText).then(function () {{
    btn.textContent = '已复制';
    setTimeout(function () {{ btn.textContent = '复制'; }}, 1500);
  }});
}}
</script></body></html>'''
    open(path, 'w', encoding='utf-8').write(doc)
    return path

p = gen_html(os.path.join(OUT, f'漏洞复现与验证报告_{SCAN}.html'))
print('OK', p)
