# -*- coding: utf-8 -*-
"""
从 Tenable Nessus 的 HTML 报告（Vulnerabilities by Host 版）中提取 主机 -> 插件 映射，
并输出弱口令/认证类风险所需的中间数据。

用法:
  python extract_nessus_hosts.py <report.html> [输出目录]

产出:
  hosts.json          {ip: [[plugin_id, plugin_name], ...]}
  ips.json            {风险编号: [ip, ...]}
  plugin_counts.txt   "次数<TAB>插件ID<TAB>插件名" 全量清单（人工核对用）
"""
import os, re, sys, json, collections

# 弱口令 / 身份认证类风险编号映射（可按报告类型扩充）
TARGETS = {
    '149334': ('A1', 'SSH 密码认证开启', '高'),
    '42263':  ('A2', 'Telnet 明文传输服务', '高'),
    '10092':  ('A3', 'FTP 明文/匿名风险', '中'),
    '185519': ('A4', 'SNMP 团体名风险', '中'),
    '11819':  ('A5', 'TFTP 无认证服务', '中'),
    '71049':  ('A6', 'SSH 弱 MAC 算法', '低'),
    '57608':  ('B1', 'SMB 签名未强制', '中'),
    '11422':  ('B2', 'Web 默认安装页', '低'),
    '50686':  ('B3', 'IP 转发开启', '低'),
    '201194': ('C1', 'OpenSSH < 9.8 RCE', '高'),
    '187201': ('C2', 'OpenSSH < 9.6 多漏洞', '中'),
    '159491': ('C3', 'OpenSSH < 8.0', '中'),
    '159490': ('C4', 'OpenSSH < 7.8', '中'),
    '269984': ('C5', 'OpenSSH < 10.1 多漏洞', '低'),
    '234554': ('C6', 'OpenSSH < 10.0 DisableForwarding', '低'),
}


def load_text(path):
    raw = open(path, 'rb').read()
    for enc in ('utf-8', 'gb18030', 'latin-1'):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode('utf-8', errors='ignore')


def parse(html_path):
    s = load_text(html_path)
    body = re.sub(r'<(style|script)[^>]*>.*?</\1>', '', s, flags=re.S | re.I)
    txt = re.sub(r'<[^>]+>', '\n', body)
    lines = [x.strip() for x in re.sub(r'\n\s*\n+', '\n', txt).split('\n') if x.strip()]
    ipre = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')
    sev = {'Critical', 'High', 'Medium', 'Low', 'Info'}
    hosts, cur, i = {}, None, 0
    while i < len(lines):
        l = lines[i]
        # Nessus 主机块特征：IP 行后紧跟 5 个数字（各严重级别计数）
        if ipre.match(l) and i + 5 < len(lines) and all(re.match(r'^\d+$', x) for x in lines[i + 1:i + 6]):
            cur = l
            hosts.setdefault(cur, [])
            i += 1
            continue
        if cur and re.match(r'^\d{4,6}$', l):
            nm = lines[i + 1] if i + 1 < len(lines) else ''
            if nm and nm not in sev and nm != '-' and not re.match(r'^[0-9.]+(\*)?$', nm):
                hosts[cur].append((l, nm))
                i += 2
                continue
        i += 1
    return hosts


def main():
    src = sys.argv[1]
    outdir = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(src))
    os.makedirs(outdir, exist_ok=True)
    hosts = parse(src)

    json.dump(hosts, open(os.path.join(outdir, 'hosts.json'), 'w', encoding='utf-8'),
              ensure_ascii=False, indent=1)

    cnt = collections.Counter()
    for v in hosts.values():
        for pid, nm in v:
            cnt[(pid, nm)] += 1
    with open(os.path.join(outdir, 'plugin_counts.txt'), 'w', encoding='utf-8') as f:
        for (pid, nm), c in cnt.most_common():
            f.write(f'{c}\t{pid}\t{nm}\n')

    ips = collections.defaultdict(list)
    key = lambda x: tuple(int(p) for p in x.split('.'))
    for ip, items in hosts.items():
        pids = {pid for pid, _ in items}
        for p, (code, _, _) in TARGETS.items():
            if p in pids:
                ips[code].append(ip)
    json.dump({k: sorted(v, key=key) for k, v in ips.items()},
              open(os.path.join(outdir, 'ips.json'), 'w', encoding='utf-8'),
              ensure_ascii=False, indent=1)

    print('hosts:', len(hosts), '| findings:', sum(len(v) for v in hosts.values()))
    for code in sorted(ips):
        print(' ', code, len(ips[code]))


if __name__ == '__main__':
    main()
