# -*- coding: utf-8 -*-
"""生成弱口令专项复测报告(HTML) + 手工复测记录表(XLSX)"""
import json, collections, html, os, datetime, sys

# 用法: python gen_report.py <数据目录(含 hosts.json/ips.json)> [输出目录] [系统名]
BASE = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
OUT = sys.argv[2] if len(sys.argv) > 2 else BASE
hosts = json.load(open(os.path.join(BASE, 'hosts.json'), encoding='utf-8'))
ips = json.load(open(os.path.join(BASE, 'ips.json'), encoding='utf-8'))

SCAN_NAME = sys.argv[3] if len(sys.argv) > 3 else 'target-idc 系统'
GEN_TIME = datetime.date.today().isoformat()
TOTAL_HOSTS = len(hosts)

def ipkey(x):
    return tuple(int(p) for p in x.split('.'))

ALL_IPS = sorted(hosts.keys(), key=ipkey)
# 涉及弱口令攻击面(认证类)的主机
A_CODES = ['A1', 'A2', 'A3', 'A4', 'A5', 'A6']
risk_ips = sorted(set(sum([ips.get(c, []) for c in A_CODES], [])), key=ipkey)

# ---------------- 漏洞条目定义 ----------------
ITEMS = [
    dict(code='A1', pid='149334', name='SSH 密码认证开启（弱口令/口令爆破入口）', level='高',
         count=len(ips.get('A1', [])), cvss='7.5（叠加弱口令时可达 9.8）',
         desc='Nessus 插件 149334 确认目标 SSH 服务接受 password 认证方式。口令认证一旦开启，攻击者可对 root/管理账号实施在线爆破或弱口令猜解；'
              '本次扫描同时发现 14 台主机运行 OpenSSH < 9.8（存在 RCE 漏洞 201194），一旦口令失守可直接获取系统权限。',
         impact='账号口令被猜解后，攻击者可直接登录服务器，执行任意命令、横向移动、窃取数据，且口令认证过程无可追溯的密钥凭据。',
         hosts=ips.get('A1', []),
         steps=[
             ('步骤 1｜确认服务与认证方式（必做，先于任何爆破）',
              'nmap -sV -p 22 --script ssh-auth-methods,ssh2-enum-algos <IP>',
              '输出中 "Authentication methods: password" 或含 password 即判定为开启口令认证；仅 publickey 则本项不适用。'),
             ('步骤 2｜手工单账号试探（验证是否真的提示输入密码）',
              'ssh -v -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 root@<IP>',
              '出现 "root@<IP>\'s password:" 提示 = 口令认证开启；返回 "Permission denied (publickey)" = 仅密钥认证，本项通过。'
              'Windows PowerShell 同样可用该命令（Win10 1809+ 自带 OpenSSH）。'),
             ('步骤 3｜弱口令字典受控验证（需书面授权 + 变更窗口）',
              'hydra -l root -P /usr/share/wordlists/weakpass.txt -t 4 -W 5 -f -vV ssh://<IP>\n'
              '# 或 medusa：medusa -h <IP> -u root -P /usr/share/wordlists/weakpass.txt -M ssh -T 4 -f',
              '严禁 -t 超过 4，避免触发账号锁定或 sshd 崩溃。-f 表示命中即停。出现 "[ssh] host: <IP> login: root password: xxx" = 弱口令成立。'),
             ('步骤 4｜54 台批量受控验证（串行，限速）',
              'while read h; do hydra -l root -P weakpass.txt -t 4 -W 3 -f ssh://$h -o ssh_result.txt; done < ssh_hosts.txt\n'
              '# 结果汇总：grep -E "login:" ssh_result.txt',
              '建议按网段分批、每批间隔 60 秒，避免触发 SOC 告警风暴与账号锁定。'),
             ('步骤 5｜主机侧口令强度自查（已获授权登录时执行）',
              'grep -E "^(PasswordAuthentication|PermitRootLogin|MaxAuthTries|PermitEmptyPasswords)" /etc/ssh/sshd_config\n'
              'awk -F: \'($2==""){print $1" << 空口令"}\' /etc/shadow\n'
              'awk -F: \'($2!~/^\\$((6|5|y|g|a)/){print $1" << 弱哈希或非 SHA 系"}\' /etc/shadow\n'
              'lastb | head -20   # 查看是否已有爆破失败记录',
              'PermitRootLogin yes / PermitEmptyPasswords yes / 存在空口令账号，均判定为不通过。lastb 出现大量失败记录说明已被爆破。'),
         ],
         judge='任意账号以弱字典口令登录成功 → 不通过（确认存在弱口令）；字典耗尽仍失败且已启用锁定策略 → 通过；仅支持 publickey → 本项不适用。',
         fix='1) 修改 /etc/ssh/sshd_config：PasswordAuthentication no、PermitRootLogin no、PermitEmptyPasswords no、MaxAuthTries 3，'
             '改毕执行 systemctl restart sshd；2) 全面启用 SSH 公钥认证并对私钥加密；3) 部署 fail2ban（maxretry=3, bantime=3600）；'
             '4) 通过 pam_pwquality 强制口令长度 ≥12 位且含大小写+数字+特殊字符；5) 对跳板机/堡垒机收敛 22 端口来源 IP。'),

    dict(code='A2', pid='42263', name='Telnet 明文传输服务（口令可被嗅探）', level='高',
         count=len(ips.get('A2', [])), cvss='8.1',
         desc='插件 42263 确认目标开放未加密 Telnet 服务。Telnet 全程明文，登录口令与操作内容可被同网段中间人直接抓取，'
              '且多数设备 Telnet 使用弱口令或出厂口令。',
         impact='同网段攻击者抓包即可获得账号口令，进而完全控制设备；部分交换机/视频终端 Telnet 权限即为最高权限。',
         hosts=ips.get('A2', []),
         steps=[
             ('步骤 1｜确认服务', 'nmap -sV -p 23 --script telnet-encryption <IP>',
              '返回 "Telnet server supports encryption: no" 或 23 端口 open 即判定存在。'),
             ('步骤 2｜手工连接验证', 'telnet <IP>\n# Windows：控制面板→启用 Telnet 客户端，或使用 PuTTY 选择 Telnet 模式',
              '出现 "login:" / "Username:" 提示符即证明服务可用；记录 banner 中的设备型号（多为交换机、DVR、工控终端）。'),
             ('步骤 3｜明文嗅探验证（同网段执行，最直观的举证）',
              'tcpdump -i eth0 -A -s0 host <IP> and port 23\n# 另一端执行 telnet 登录，观察明文口令',
              '若能直接看到账号与口令字符 → 判定不通过，截图留存作为证据。'),
             ('步骤 4｜弱口令/出厂口令验证（受控）',
              'hydra -l admin -P /usr/share/wordlists/default-pass.txt -t 4 -W 5 -f telnet://<IP>',
              '命中任一账号即判定为不通过。常见出厂组合：admin/admin、admin/12345、root/admin。'),
         ],
         judge='23 端口可达且能进入登录交互 → 不通过；登录成功（无论强弱口令）→ 严重不通过；端口不可达或服务已关闭 → 通过。',
         fix='1) 立即关闭 Telnet：systemctl disable --now telnet.socket（网络设备执行 undo telnet server enable）；'
             '2) 改用 SSHv2 并开启密钥认证；3) 若设备不支持 SSH，须通过 ACL 限制 23 端口仅允许堡垒机/网管段访问。'),

    dict(code='A3', pid='10092', name='FTP 服务（匿名登录/明文口令/弱口令）', level='中',
         count=len(ips.get('A3', [])), cvss='7.5（匿名可写时）',
         desc='插件 10092 确认目标开放 FTP 服务。FTP 使用明文传输账号口令，且常存在匿名访问、弱口令问题；'
              '其中 2 台主机 FTP 存在后向移植补丁检测项（39519），需一并核查版本。',
         impact='匿名可读导致源码/配置文件泄露；匿名可写可被植入后门、Webshell；明文口令被嗅探后可直接登录系统。',
         hosts=ips.get('A3', []),
         steps=[
             ('步骤 1｜确认服务与匿名访问', 'nmap -sV -p 21 --script ftp-anon,ftp-syst,ftp-vsftpd-backdoor <IP>',
              'ftp-anon 输出 "Anonymous FTP login allowed" 即存在匿名；列出可写目录则风险升级为高。'),
             ('步骤 2｜手工匿名登录验证', 'ftp <IP>\n# 用户名输入 anonymous，密码留空或任意邮箱\n# 登录后执行 ls -la、put test.txt 验证读写权限',
              '能登录 = 存在匿名访问；能 put 上传成功 = 匿名可写，判定为严重。'),
             ('步骤 3｜明文口令嗅探（举证）', 'tcpdump -i eth0 -A -s0 host <IP> and port 21\n# 同时用客户端登录',
              '抓到 USER/PASS 明文 → 不通过。'),
             ('步骤 4｜弱口令受控验证',
              'hydra -L /usr/share/wordlists/users.txt -P /usr/share/wordlists/weakpass.txt -t 4 -W 5 -f ftp://<IP>\n'
              '# 重点测试 ftp/ftp、admin/admin、www/www',
              '命中即不通过（弱口令）。'),
         ],
         judge='匿名可读 = 中危不通过；匿名可写 = 高危不通过；弱口令登录成功 = 高危不通过；需认证且字典未命中 = 通过（仍建议改 SFTP）。',
         fix='1) vsftpd：anonymous_enable=NO、local_enable 按需、chroot_local_user=YES；'
             '2) 改用 SFTP（基于 SSH）或 FTPS（显式 TLS）；3) 配置 allow_writeable_chroot 与被动端口范围并加防火墙白名单；'
             '4) 账号口令纳入统一口令策略管理。'),

    dict(code='A4', pid='185519', name='SNMP 服务（默认团体名 public/private）', level='中',
         count=len(ips.get('A4', [])), cvss='7.5（v1/v2c 可读写）',
         desc='插件 185519 确认目标开放 SNMP 服务。若使用出厂团体名 public/private，攻击者可读取设备完整 MIB 信息'
              '（接口、路由表、进程、账号、运行配置），v2c 团体名同样明文传输。',
         impact='信息泄露（网络拓扑、口令配置、进程列表）；团体名可写时可直接修改设备配置，造成网络中断。',
         hosts=ips.get('A4', []),
         steps=[
             ('步骤 1｜团体名探测', 'nmap -sU -p 161 --script snmp-brute <IP>\nonesixtyone -c /usr/share/doc/onesixtyone/dict.txt <IP>',
              '返回类似 "<IP> [public] Linux ..." 即为团体名命中。'),
             ('步骤 2｜手工读取验证', 'snmpwalk -v2c -c public <IP> 1.3.6.1.2.1.1\nsnmpwalk -v2c -c public <IP> 1.3.6.1.2.1.25.4.2.1.2  # 进程列表\nsnmp-check <IP> -c public',
              '能返回系统描述/进程/接口数据 = 可读，判定不通过。'),
             ('步骤 3｜写入权限验证',
              'snmpset -v2c -c private <IP> 1.3.6.1.2.1.1.4.0 s "test"\n# 成功返回则团体名可写',
              '可写 = 高危不通过；建议在变更窗口测试，写入后立即改回原值。'),
         ],
         judge='使用 public/private 出厂团体名可读 = 不通过；可读且可写 = 高危不通过；已改用强团体名或 SNMPv3(authPriv) = 通过。',
         fix='1) 立即更换为非字典强团体名（≥16 位随机串）；2) 升级 SNMPv3 并启用 authPriv 加密认证；'
             '3) 在设备侧配置 SNMP ACL，仅允许网管服务器；4) 关闭不必要的 SNMP 写权限（ro 模式）。'),

    dict(code='A5', pid='11819', name='TFTP 服务（无认证文件传输）', level='中',
         count=len(ips.get('A5', [])), cvss='6.5',
         desc='插件 11819 确认目标开放 TFTP（UDP 69）。TFTP 无任何认证机制，任何可达主机均可读取/写入已知文件名，'
              '常见于交换机、IP 电话、无盘终端的配置文件与镜像传输。',
         impact='配置文件（含口令、SNMP 团体名、Radius 密钥）可被任意下载；若开启写入可覆盖启动配置，导致设备被完全控制。',
         hosts=ips.get('A5', []),
         steps=[
             ('步骤 1｜服务确认与文件枚举', 'nmap -sU -p 69 --script tftp-enum <IP>',
              '返回可读取文件列表即判定存在风险。'),
             ('步骤 2｜手工下载验证',
              'tftp <IP>\ntftp> get config.txt\n# Linux：tftp <IP> -c get running-config\n# 常见文件名：startup-config / running-config / config.txt / boot.ini',
              '任一文件成功下载 = 不通过；下载到含明文口令的配置文件 = 高危。'),
             ('步骤 3｜写入验证（变更窗口、谨慎）', 'tftp> put test-write.txt',
              '上传成功 = 高危不通过，验证后删除测试文件。'),
         ],
         judge='可读取敏感配置文件 = 不通过；可写入 = 高危不通过；服务必须保留时仅允许指定 IP 且限定目录 = 有条件通过。',
         fix='1) 关闭 tftpd 服务（systemctl disable --now tftp；网络设备 no tftp-server）；'
             '2) 若业务必须，限定 tftp 根目录并配置 IP 白名单、设置为只读；3) 配置传输完成后立即关闭服务（按需开启）。'),

    dict(code='A6', pid='71049', name='SSH 弱 MAC 算法启用（hmac-sha1）', level='低',
         count=len(ips.get('A6', [])), cvss='2.6',
         desc='插件 71049 确认 SSH 服务端仍启用 SHA-1 系列 HMAC 算法。该类算法抗碰撞强度不足，'
              '在具备中间人条件时可被降级利用，通常与口令认证（A1）叠加形成实际风险。',
         impact='会话完整性保护不足，配合降级攻击可篡改会话；单独利用难度高，属配置加固项。',
         hosts=ips.get('A6', []),
         steps=[
             ('步骤 1｜算法枚举', 'nmap -p 22 --script ssh2-enum-algos <IP>',
              'MAC algorithms 中出现 hmac-sha1 / hmac-sha1-96 / umac-64 等即命中。'),
             ('步骤 2｜手工指定弱算法验证',
              'ssh -o MACs=hmac-sha1 -o PreferredAuthentications=password user@<IP>',
              '若仍可成功协商并完成登录 = 服务端确实接受弱 MAC，判定不通过。'),
         ],
         judge='服务端接受 hmac-sha1 且可完成协商 = 不通过；仅 hmac-sha2-256/512 与 etm 系列 = 通过。',
         fix='在 /etc/ssh/sshd_config 增加：\nMACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256\n'
             'KexAlgorithms 与 Ciphers 同步收敛为强套件后 systemctl restart sshd。'),

    dict(code='B1', pid='57608', name='SMB 签名未强制（空会话/中继风险）', level='中',
         count=len(ips.get('B1', [])), cvss='5.3',
         desc='插件 57608 确认 SMB 服务未强制签名。可配合空会话、弱口令进行 NTLM 中继或哈希传递；'
              '该主机同时存在 Web 默认安装页（11422），需一并核查是否存在默认口令。',
         impact='攻击者可在无口令情况下枚举共享、用户名与口令策略；结合中继可获取主机权限。',
         hosts=ips.get('B1', []),
         steps=[
             ('步骤 1｜签名与共享枚举', 'nmap -p 139,445 --script smb-security-mode,smb-enum-shares,smb-enum-users <IP>',
              'smb-security-mode 输出 "message_signing: disabled" 即命中；smb-enum-users 能列出用户则风险升级。'),
             ('步骤 2｜空会话与弱口令验证', 'crackmapexec smb <IP> -u \'\' -p \'\' --shares\ncrackmapexec smb <IP> -u Administrator -p weakpass.txt',
              '空会话可列出共享 = 不通过；弱口令命中 = 高危不通过。'),
         ],
         judge='签名未强制 = 不通过；空会话可枚举 = 高危不通过；签名强制且无空会话 = 通过。',
         fix='Windows：组策略 → Microsoft 网络服务器：数字签名通信(始终) 启用；注册表 RequireSecuritySignature=1。'
             'Samba：server signing = mandatory，并禁用 guest 与匿名共享。'),

    dict(code='B2', pid='11422', name='Web 默认安装页（疑似默认口令）', level='低',
         count=len(ips.get('B2', [])), cvss='5.3',
         desc='插件 11422 确认目标 Web 服务返回默认安装页面，说明组件以默认配置上线，'
              '管理后台极可能沿用出厂口令（admin/admin、admin/123456 等）。',
         impact='管理后台被直接登录，可上传 Webshell 或篡改业务；默认页泄露中间件版本，辅助定向攻击。',
         hosts=ips.get('B2', []),
         steps=[
             ('步骤 1｜页面与后台识别', 'curl -s -I http://<IP>/\ncurl -s http://<IP>/ | head -50\nwhatweb http://<IP>',
              '返回 Apache/IIS/nginx 默认欢迎页即命中。'),
             ('步骤 2｜默认路径与默认口令验证',
              'dirb http://<IP> /usr/share/dirb/wordlists/common.txt\n'
              'hydra -l admin -P /usr/share/wordlists/default-pass.txt http-post-form://<IP>/login:user=^USER^&pass=^PASS^:F=incorrect',
              '后台可访问且默认口令登录成功 = 高危不通过。'),
         ],
         judge='默认页可达 = 不通过（信息泄露）；默认口令可登录后台 = 高危不通过；已删除默认页并改密 = 通过。',
         fix='删除/替换默认欢迎页与示例站点；修改所有默认管理口令；后台路径改名并限制来源 IP；关闭目录列表与版本回显（ServerTokens Prod）。'),
]

# OpenSSH 版本类漏洞（弱口令失守后的危害放大项）
C_ITEMS = [
    dict(code='C1', pid='201194', name='OpenSSH < 9.8 RCE', level='高', count=len(ips.get('C1', []))),
    dict(code='C2', pid='187201', name='OpenSSH < 9.6 多漏洞', level='中', count=len(ips.get('C2', []))),
    dict(code='C3', pid='159491', name='OpenSSH < 8.0', level='中', count=len(ips.get('C3', []))),
    dict(code='C4', pid='159490', name='OpenSSH < 7.8', level='中', count=len(ips.get('C4', []))),
    dict(code='C5', pid='269984', name='OpenSSH < 10.1 多漏洞', level='低', count=len(ips.get('C5', []))),
    dict(code='C6', pid='234554', name='OpenSSH < 10.0 DisableForwarding', level='低', count=len(ips.get('C6', []))),
]

NOCRED = len(ips.get('A1', []))  # 占位，实际用 110723
no_cred_hosts = [ip for ip in ALL_IPS if '110723' in {pid for pid, _ in hosts[ip]}]

# ---------------- 生成 XLSX ----------------
def gen_xlsx(path):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    head_fill = PatternFill('solid', fgColor='1F4E79')
    head_font = Font(color='FFFFFF', bold=True, size=10)
    thin = Side(style='thin', color='BFBFBF')
    bd = Border(left=thin, right=thin, top=thin, bottom=thin)
    wrap = Alignment(wrap_text=True, vertical='center')
    center = Alignment(horizontal='center', vertical='center', wrap_text=True)
    lv_fill = {'高': PatternFill('solid', fgColor='FFC7CE'), '中': PatternFill('solid', fgColor='FFEB9C'),
               '低': PatternFill('solid', fgColor='D9E1F2')}

    def style_header(ws, row=1):
        for c in ws[row]:
            c.fill = head_fill; c.font = head_font; c.alignment = center; c.border = bd

    # Sheet1 统计汇总
    ws = wb.active; ws.title = '统计汇总'
    ws.append(['编号', '插件ID', '风险项', '风险等级', '涉及主机数', 'CVSS 参考', '主要危害', '复测结论(通过/不通过/不适用)'])
    for it in ITEMS:
        ws.append([it['code'], it['pid'], it['name'], it['level'], it['count'], it['cvss'], it['impact'][:40] + '...', ''])
    ws.append([])
    ws.append(['关联项', '插件ID', '风险项', '风险等级', '涉及主机数', 'CVSS 参考', '说明', '复测结论'])
    for it in C_ITEMS:
        ws.append([it['code'], it['pid'], it['name'], it['level'], it['count'], '-', '弱口令失守后可直接被利用，需与 A1 合并处置', ''])
    ws.append([])
    ws.append(['扫描范围', SCAN_NAME, '主机总数', TOTAL_HOSTS, '涉及认证类攻击面主机', len(risk_ips), '无凭据扫描主机', len(no_cred_hosts)])
    style_header(ws)
    for i, w in enumerate([8, 10, 42, 10, 12, 16, 50, 26], 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    for r in range(2, ws.max_row + 1):
        for c in ws[r]:
            c.border = bd; c.alignment = wrap
        v = ws.cell(r, 4).value
        if v in lv_fill:
            ws.cell(r, 4).fill = lv_fill[v]; ws.cell(r, 4).alignment = center
    ws.freeze_panes = 'A2'

    # Sheet2 主机复测明细
    ws2 = wb.create_sheet('主机复测明细')
    hdr = ['序号', '主机IP', 'A1 SSH口令认证', 'A2 Telnet', 'A3 FTP', 'A4 SNMP', 'A5 TFTP', 'A6 SSH弱MAC',
           'B1 SMB签名', 'B2 默认页', 'OpenSSH版本漏洞', '风险等级(初判)', '复测结果', '复测方式(命令编号)', '复测人', '复测时间', '备注/证据']
    ws2.append(hdr)
    code_of_pid = {'149334': 'A1', '42263': 'A2', '10092': 'A3', '185519': 'A4', '11819': 'A5',
                   '71049': 'A6', '57608': 'B1', '11422': 'B2', '201194': 'C1', '187201': 'C2',
                   '159491': 'C3', '159490': 'C4', '269984': 'C5', '234554': 'C6'}
    cmaps = {'C1': 'OpenSSH<9.8 RCE', 'C2': 'OpenSSH<9.6', 'C3': 'OpenSSH<8.0', 'C4': 'OpenSSH<7.8',
             'C5': 'OpenSSH<10.1', 'C6': 'OpenSSH<10.0'}
    for idx, ip in enumerate(ALL_IPS, 1):
        pids = {pid for pid, _ in hosts[ip]}
        own = {code_of_pid[p] for p in pids if p in code_of_pid}
        cs = [cmaps[c] for c in ['C1', 'C2', 'C3', 'C4', 'C5', 'C6'] if c in own]
        if 'A2' in own or 'A1' in own and 'C1' in own:
            lvl = '高'
        elif any(c in own for c in ['A1', 'A3', 'A4', 'A5', 'B1']):
            lvl = '中'
        elif own - {'C5', 'C6'}:
            lvl = '低'
        else:
            lvl = '无'
        ws2.append([idx, ip,
                    '是' if 'A1' in own else '', '是' if 'A2' in own else '', '是' if 'A3' in own else '',
                    '是' if 'A4' in own else '', '是' if 'A5' in own else '', '是' if 'A6' in own else '',
                    '是' if 'B1' in own else '', '是' if 'B2' in own else '',
                    ';'.join(cs), lvl, '', '', '', '', ''])
    style_header(ws2)
    for i, w in enumerate([6, 16, 16, 11, 9, 11, 11, 13, 12, 11, 30, 14, 14, 20, 10, 14, 40], 1):
        ws2.column_dimensions[get_column_letter(i)].width = w
    for r in range(2, ws2.max_row + 1):
        for c in ws2[r]:
            c.border = bd; c.alignment = center
        v = ws2.cell(r, 12).value
        if v in lv_fill:
            ws2.cell(r, 12).fill = lv_fill[v]
        elif v == '无':
            ws2.cell(r, 12).fill = PatternFill('solid', fgColor='E2EFDA')
        if ws2.cell(r, 13).value == '':
            ws2.cell(r, 13).value = '待复测'
    ws2.freeze_panes = 'C2'

    # Sheet3 复测命令速查
    ws3 = wb.create_sheet('复测命令速查')
    ws3.append(['风险项编号', '风险项', '步骤', '操作命令', '预期结果/判定要点'])
    for it in ITEMS:
        for i, (title, cmd, exp) in enumerate(it['steps'], 1):
            ws3.append([it['code'], it['name'], title, cmd, exp])
    style_header(ws3)
    for i, w in enumerate([12, 34, 34, 78, 60], 1):
        ws3.column_dimensions[get_column_letter(i)].width = w
    for r in range(2, ws3.max_row + 1):
        for c in ws3[r]:
            c.border = bd; c.alignment = wrap
        ws3.cell(r, 4).font = Font(name='Consolas', size=9)
    ws3.freeze_panes = 'A2'

    # Sheet4 弱口令字典建议
    ws4 = wb.create_sheet('弱口令字典建议')
    ws4.append(['类别', '示例（复测时按授权范围裁剪）', '用途'])
    rows4 = [
        ('空口令/同名口令', '(空)、root、admin、test、123456、password', '验证空口令与账号同名口令'),
        ('常见弱口令 Top20', '123456、123456789、qwerty、111111、abc123、admin123、root123、P@ssw0rd、1q2w3e4r、666666', '通用弱口令快速验证'),
        ('厂商/设备出厂口令', 'admin/admin、admin/12345、root/admin、admin/admin123、user/user、cisco/cisco、huawei/huawei@123', '网络设备、视频终端、工控设备出厂口令'),
        ('单位特征口令', '公司名+2024/2025/2026、系统名+@123、<单位缩写>@123 等（须经授权确认）', '针对本单位的字典，命中率最高'),
        ('季节型口令', 'Abcd@1234、Admin@123、Qwerty@12345、Passw0rd!', '符合复杂度要求的"伪强口令"'),
    ]
    for r in rows4:
        ws4.append(list(r))
    ws4.append([])
    ws4.append(['说明', '字典规模建议控制在 100~500 条以内，并发 -t 4 以下，单目标失败重试间隔 ≥3 秒，'
                '避免触发账号锁定与 sshd 资源耗尽；所有测试必须在书面授权与变更窗口内执行。', ''])
    style_header(ws4)
    for i, w in enumerate([22, 96, 40], 1):
        ws4.column_dimensions[get_column_letter(i)].width = w
    for r in range(2, ws4.max_row + 1):
        for c in ws4[r]:
            c.border = bd; c.alignment = wrap

    wb.save(path)
    return path

# ---------------- 生成 HTML ----------------
def gen_html(path):
    e = html.escape
    def cmds(txt):
        return html.escape(txt)

    lvl_cls = {'高': 'lv-high', '中': 'lv-mid', '低': 'lv-low'}
    # 统计条
    stat_rows = ''.join(
        f'<tr><td class="c">{it["code"]}</td><td>{e(it["name"])}</td>'
        f'<td class="c"><span class="lv {lvl_cls[it["level"]]}">{it["level"]}</span></td>'
        f'<td class="c">{it["count"]}</td><td class="c">{e(it["cvss"])}</td>'
        f'<td>{e(it["impact"][:46])}…</td><td class="c"><a href="#{it["code"]}">查看复测方式</a></td></tr>'
        for it in ITEMS)

    c_rows = ''.join(
        f'<tr><td class="c">{it["code"]}</td><td>{e(it["name"])}</td>'
        f'<td class="c"><span class="lv {lvl_cls[it["level"]]}">{it["level"]}</span></td>'
        f'<td class="c">{it["count"]}</td><td>弱口令一旦被猜解，攻击者可直接利用该漏洞获取系统权限，须与 A1 合并处置</td></tr>'
        for it in C_ITEMS)

    item_html = []
    for it in ITEMS:
        steps = []
        for i, (title, cmd, exp) in enumerate(it['steps'], 1):
            steps.append(f'''
      <div class="step">
        <div class="step-t">{e(title)}</div>
        <div class="cmdbox"><button class="copy" onclick="cp(this)">复制</button><pre>{cmds(cmd)}</pre></div>
        <div class="step-e"><b>判定要点：</b>{e(exp)}</div>
      </div>''')
        hl = ''.join(f'<span class="ip">{e(x)}</span>' for x in sorted(it['hosts'], key=ipkey))
        item_html.append(f'''
  <section class="card" id="{it['code']}">
    <div class="card-h">
      <span class="code">{it['code']}</span>
      <h3>{e(it['name'])}</h3>
      <span class="lv {lvl_cls[it['level']]}">{it['level']}危</span>
      <span class="meta">插件 {it['pid']} ｜ 涉及 {it['count']} 台 ｜ CVSS {e(it['cvss'])}</span>
    </div>
    <div class="card-b">
      <div class="blk"><h4>漏洞描述</h4><p>{e(it['desc'])}</p></div>
      <div class="blk"><h4>潜在危害</h4><p>{e(it['impact'])}</p></div>
      <div class="blk"><h4>涉及主机（{it['count']} 台）</h4><div class="iplist">{hl}</div></div>
      <div class="blk"><h4>手工复测方式</h4>{''.join(steps)}</div>
      <div class="blk judge"><h4>通过/不通过判定标准</h4><p>{e(it['judge'])}</p></div>
      <div class="blk fix"><h4>整改建议</h4><pre class="fixpre">{cmds(it['fix'])}</pre></div>
    </div>
  </section>''')

    # 主机明细表
    code_of_pid = {'149334': 'A1', '42263': 'A2', '10092': 'A3', '185519': 'A4', '11819': 'A5',
                   '71049': 'A6', '57608': 'B1', '11422': 'B2', '201194': 'C1', '187201': 'C2',
                   '159491': 'C3', '159490': 'C4', '269984': 'C5', '234554': 'C6'}
    trs = []
    for idx, ip in enumerate(ALL_IPS, 1):
        pids = {pid for pid, _ in hosts[ip]}
        own = {code_of_pid[p] for p in pids if p in code_of_pid}
        tags = ''.join(f'<b class="tag t-{c}">{c}</b>' for c in ['A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'B1', 'B2'] if c in own) or '<span class="none">—</span>'
        trs.append(f'<tr><td class="c">{idx}</td><td class="ipc">{e(ip)}</td><td>{tags}</td><td class="c"></td><td class="c"></td></tr>')
    host_table = ''.join(trs)

    doc = f'''<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>弱口令专项复测报告 · {e(SCAN_NAME)}</title>
<style>
*{{box-sizing:border-box}}
body{{margin:0;font-family:"Microsoft YaHei","PingFang SC","Segoe UI",Helvetica,Arial,sans-serif;
background:#f4f6f9;color:#1f2937;line-height:1.75;font-size:14px}}
.wrap{{max-width:1180px;margin:0 auto;padding:28px 22px 80px}}
header.top{{background:linear-gradient(135deg,#123a5e,#1f6feb);color:#fff;padding:34px 30px;border-radius:12px;
box-shadow:0 8px 24px rgba(18,58,94,.18)}}
header.top h1{{margin:0 0 6px;font-size:26px;letter-spacing:.5px}}
header.top .sub{{opacity:.9;font-size:14px}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin:22px 0}}
.kpi{{background:#fff;border:1px solid #e3e8ef;border-radius:10px;padding:16px;text-align:center}}
.kpi .n{{font-size:28px;font-weight:700;color:#1f6feb}}
.kpi .l{{font-size:12px;color:#64748b;margin-top:4px}}
.kpi.danger .n{{color:#d92d20}} .kpi.warn .n{{color:#d97706}}
nav.toc{{background:#fff;border:1px solid #e3e8ef;border-radius:10px;padding:14px 18px;margin-bottom:22px}}
nav.toc b{{margin-right:10px;color:#123a5e}}
nav.toc a{{display:inline-block;margin:4px 10px 4px 0;color:#1f6feb;text-decoration:none;font-size:13px}}
nav.toc a:hover{{text-decoration:underline}}
h2.sec{{font-size:19px;margin:34px 0 14px;padding-left:11px;border-left:4px solid #1f6feb;color:#123a5e}}
table{{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden;
box-shadow:0 1px 3px rgba(16,24,40,.06);font-size:13px}}
th{{background:#eef2f7;color:#123a5e;font-weight:600;padding:11px 10px;text-align:left;border-bottom:1px solid #dbe3ec}}
td{{padding:10px;border-bottom:1px solid #eef2f7;vertical-align:middle}}
tr:last-child td{{border-bottom:none}}
.c{{text-align:center}}
.lv{{display:inline-block;padding:2px 9px;border-radius:11px;font-size:12px;font-weight:600;color:#fff}}
.lv-high{{background:#d92d20}} .lv-mid{{background:#d97706}} .lv-low{{background:#3b82f6}}
.card{{background:#fff;border:1px solid #e3e8ef;border-radius:12px;margin:18px 0;overflow:hidden;
box-shadow:0 2px 8px rgba(16,24,40,.05)}}
.card-h{{background:#f8fafc;border-bottom:1px solid #e3e8ef;padding:14px 18px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}}
.card-h h3{{margin:0;font-size:16px;color:#123a5e;flex:1}}
.code{{background:#123a5e;color:#fff;padding:3px 10px;border-radius:6px;font-weight:700;font-size:13px}}
.meta{{font-size:12px;color:#64748b}}
.card-b{{padding:16px 20px}}
.blk{{margin-bottom:14px}}
.blk h4{{margin:0 0 6px;font-size:14px;color:#1f6feb}}
.blk p{{margin:0;color:#374151}}
.iplist{{display:flex;flex-wrap:wrap;gap:6px}}
.ip{{background:#f1f5f9;border:1px solid #dbe3ec;border-radius:4px;padding:2px 7px;font-family:Consolas,monospace;font-size:12px;color:#0f172a}}
.step{{border-left:3px solid #1f6feb;background:#fbfcfe;padding:10px 14px;margin:10px 0;border-radius:0 8px 8px 0}}
.step-t{{font-weight:600;color:#123a5e;font-size:13px;margin-bottom:6px}}
.cmdbox{{position:relative;background:#0f172a;border-radius:8px;padding:12px 14px;margin:6px 0}}
.cmdbox pre{{margin:0;color:#e2e8f0;font-family:Consolas,"Courier New",monospace;font-size:12.5px;white-space:pre-wrap;word-break:break-all}}
.copy{{position:absolute;top:6px;right:6px;background:#334155;color:#e2e8f0;border:none;border-radius:5px;
padding:3px 10px;font-size:11px;cursor:pointer}}
.copy:hover{{background:#1f6feb}}
.step-e{{font-size:12.5px;color:#475569;background:#fff;border:1px dashed #cbd5e1;border-radius:6px;padding:7px 10px}}
.judge p{{background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:10px 12px}}
.fixpre{{background:#ecfdf5;border:1px solid #a7f3d0;border-radius:8px;padding:11px 13px;margin:0;
font-family:Consolas,monospace;font-size:12.5px;white-space:pre-wrap;color:#065f46}}
.tag{{display:inline-block;background:#eef2ff;color:#3730a3;border:1px solid #c7d2fe;border-radius:4px;
padding:1px 6px;font-size:11px;margin:2px 3px 2px 0}}
.none{{color:#94a3b8}}
.ipc{{font-family:Consolas,monospace}}
.note{{background:#fff;border:1px solid #e3e8ef;border-left:4px solid #d97706;border-radius:8px;padding:14px 18px;margin:14px 0}}
.note h4{{margin:0 0 6px;color:#92400e;font-size:14px}}
.note ul{{margin:6px 0 0;padding-left:20px}} .note li{{margin:3px 0}}
footer{{margin-top:40px;text-align:center;color:#94a3b8;font-size:12px}}
@media print{{body{{background:#fff}}.card,.wrap{{box-shadow:none}}nav.toc{{display:none}}}}
</style></head><body><div class="wrap">

<header class="top">
  <h1>弱口令专项漏洞复测报告</h1>
  <div class="sub">检测对象：{e(SCAN_NAME)}　｜　报告生成日期：{GEN_TIME}　｜　数据来源：Tenable Nessus 扫描结果（Vulnerabilities by Host）</div>
</header>

<div class="kpis">
  <div class="kpi"><div class="n">{TOTAL_HOSTS}</div><div class="l">扫描主机总数</div></div>
  <div class="kpi danger"><div class="n">{len(risk_ips)}</div><div class="l">存在认证类攻击面主机</div></div>
  <div class="kpi danger"><div class="n">{len(ips.get('A1', []))}</div><div class="l">SSH 口令认证开启</div></div>
  <div class="kpi warn"><div class="n">{len(ips.get('A2', []))}</div><div class="l">Telnet 明文服务</div></div>
  <div class="kpi warn"><div class="n">{len(ips.get('A3', []))}</div><div class="l">FTP 服务</div></div>
  <div class="kpi warn"><div class="n">{len(ips.get('A4', []))}</div><div class="l">SNMP 服务</div></div>
  <div class="kpi"><div class="n">{len(no_cred_hosts)}</div><div class="l">无凭据扫描主机</div></div>
</div>

<nav class="toc"><b>快速导航</b>
  <a href="#s1">一、概述与统计</a><a href="#s2">二、复测说明</a><a href="#s3">三、漏洞与复测方式</a>
  <a href="#s4">四、主机明细</a><a href="#s5">五、整改建议</a>
  {''.join(f'<a href="#{it["code"]}">{it["code"]} {e(it["name"][:14])}</a>' for it in ITEMS)}
</nav>

<h2 class="sec" id="s1">一、概述与漏洞统计</h2>
<p>本次 Nessus 扫描共覆盖 <b>{TOTAL_HOSTS}</b> 台主机（10.10.12.0/24、10.10.20.0/24、10.10.30.0/24、10.10.40.0/24 及 10.10.100.0/24 等网段），
共产生 85 类检测项。经筛选，与<b>弱口令 / 身份认证</b>直接相关的风险项共 <b>{len(ITEMS)}</b> 类，涉及主机 <b>{len(risk_ips)}</b> 台，
占扫描总量的 {len(risk_ips)*100//TOTAL_HOSTS}%。其中 <b>{len(no_cred_hosts)}</b> 台主机在扫描时未提供登录凭据（插件 110723），
说明本次为<b>非授权登录式（无凭据）扫描</b>，扫描器无法核查系统本地账号口令强度，因此本报告将"可口令认证攻击面"全部列为待人工复测项。</p>

<table>
<thead><tr><th style="width:56px">编号</th><th>风险项</th><th style="width:80px">风险等级</th><th style="width:90px">涉及主机</th><th style="width:130px">CVSS 参考</th><th>主要危害</th><th style="width:110px">复测方式</th></tr></thead>
<tbody>{stat_rows}</tbody></table>

<h4 style="margin:22px 0 8px;color:#123a5e">关联风险项：弱口令一旦失守即被直接利用的版本漏洞</h4>
<table>
<thead><tr><th style="width:56px">编号</th><th>风险项</th><th style="width:80px">风险等级</th><th style="width:90px">涉及主机</th><th>说明</th></tr></thead>
<tbody>{c_rows}</tbody></table>

<h2 class="sec" id="s2">二、复测说明（手工验证须知）</h2>
<div class="note">
  <h4>为什么必须手工复测</h4>
  <ul>
    <li>本次为无凭据扫描，Nessus <b>未执行任何口令猜解</b>，报告中不存在"已确认弱口令"条目，所有口令类风险均为<b>潜在攻击面</b>，需要人工确认。</li>
    <li>扫描器仅能证明"服务端接受口令认证"，无法判断口令强度；是否构成弱口令漏洞，必须以<b>实际登录成功</b>为准。</li>
    <li>本报告统计口径：以插件 149334（SSH 口令认证）、42263（Telnet）、10092（FTP）、185519（SNMP）、11819（TFTP）等认证类检测项命中主机为准。</li>
  </ul>
</div>
<div class="note">
  <h4>复测纪律（务必遵守）</h4>
  <ul>
    <li>所有爆破类操作须在<b>书面授权</b>与<b>变更窗口</b>内执行，提前告知业务方与 SOC，避免告警风暴。</li>
    <li>并发线程 ≤ 4，重试间隔 ≥ 3 秒，优先使用 <code>-f</code> 命中即停，防止账号锁定与 sshd 资源耗尽。</li>
    <li>先做<b>服务与认证方式确认</b>（步骤 1、2），再做字典验证，避免对仅支持密钥认证的主机误判。</li>
    <li>复测过程留存截图与命令输出，填入《弱口令复测记录表》对应列，形成可验证证据链。</li>
    <li>测试环境建议：Kali Linux 2024+（自带 hydra/medusa/nmap/onesixtyone/snmpwalk/crackmapexec）或 WSL2；Windows 端可用自带 OpenSSH + PuTTY + Nmap。</li>
  </ul>
</div>

<h2 class="sec" id="s3">三、漏洞详情与手工复测方式</h2>
{''.join(item_html)}

<h2 class="sec" id="s4">四、主机明细与复测记录</h2>
<p>下表列出全部 {TOTAL_HOSTS} 台主机及初判风险项标签（A1~B2 对应第三章节编号）。
逐台复测时将结果填入《弱口令复测记录表_target-idc.xlsx》的"主机复测明细"页，包含复测结果、复测人、复测时间与备注证据四列。</p>
<table>
<thead><tr><th style="width:50px">序号</th><th style="width:150px">主机 IP</th><th>初判风险项</th><th style="width:120px">复测结果</th><th style="width:120px">复测人/时间</th></tr></thead>
<tbody>{host_table}</tbody></table>

<h2 class="sec" id="s5">五、整改建议汇总</h2>
<div class="note">
  <h4>优先级处置顺序</h4>
  <ul>
    <li><b>P0（立即整改）</b>：A2 Telnet 明文服务（{len(ips.get('A2', []))} 台）—— 明文传输 + 出厂口令，风险最高，应优先关闭并改 SSH。</li>
    <li><b>P0（立即整改）</b>：A1 SSH 口令认证（{len(ips.get('A1', []))} 台）中复测命中弱口令的主机 —— 24 小时内改密并关闭口令认证。</li>
    <li><b>P1（一周内）</b>：C1 OpenSSH < 9.8 RCE（{len(ips.get('C1', []))} 台）、A3 FTP 匿名/弱口令（{len(ips.get('A3', []))} 台）、A4 SNMP 团体名（{len(ips.get('A4', []))} 台）。</li>
    <li><b>P2（一个月内）</b>：A5 TFTP、B1 SMB 签名、A6 SSH 弱算法、B2 默认安装页，以及 C2~C6 版本类加固。</li>
  </ul>
</div>
<div class="note">
  <h4>长效机制</h4>
  <ul>
    <li>全量设备管理口收敛至堡垒机，22/23/21/161/69 端口按 ACL 最小化放行。</li>
    <li>统一口令策略：长度 ≥12 位、三类字符组合、90 天更换、5 次内不可重复；禁止出厂口令与空口令。</li>
    <li>运维账号启用密钥或双因子认证，禁用 root 直接登录；关键设备启用 fail2ban / 登录失败锁定。</li>
    <li>将弱口令专项纳入季度漏扫与复测闭环，每次扫描必须提供凭据以覆盖本地口令策略核查。</li>
  </ul>
</div>

<footer>{e(SCAN_NAME)} · 弱口令专项复测报告 · 生成于 {GEN_TIME} · 本报告仅供授权范围内安全测评使用</footer>
</div>
<script>
function cp(btn) {{
  var pre = btn.nextElementSibling;
  var txt = pre.innerText;
  navigator.clipboard.writeText(txt).then(function () {{
    btn.textContent = '已复制';
    setTimeout(function () {{ btn.textContent = '复制'; }}, 1500);
  }});
}}
</script></body></html>'''
    open(path, 'w', encoding='utf-8').write(doc)
    return path

os.makedirs(OUT, exist_ok=True)
tag = SCAN_NAME.replace(' ', '')
xlsx = gen_xlsx(os.path.join(OUT, f'弱口令复测记录表_{tag}.xlsx'))
htmlp = gen_html(os.path.join(OUT, f'弱口令专项复测报告_{tag}.html'))
print('generated')
print(xlsx)
print(htmlp)
