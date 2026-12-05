# -*- coding: utf-8 -*-
"""从 Nessus HTML 报告提取 主机 -> [插件ID, 名称, 严重级别, CVSS] 全量数据"""
import os, re, sys, json, collections

def load_text(path):
    raw = open(path, 'rb').read()
    for enc in ('utf-8', 'gb18030', 'latin-1'):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode('utf-8', errors='ignore')

src = sys.argv[1]
outdir = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(src))
os.makedirs(outdir, exist_ok=True)
s = load_text(src)

# 1) 从汇总表格行提取 插件ID -> (severity, cvss, name)
meta = {}
for r in re.findall(r'<tr class="plugin-row[^"]*">(.*?)</tr>', s, flags=re.S):
    t = re.sub(r'<[^>]+>', '\n', r)
    parts = [x.strip() for x in t.split('\n') if x.strip()]
    parts = [p for p in parts if p != '-']
    if len(parts) >= 3 and re.match(r'^\d{4,6}$', parts[-2]):
        sev, cvss, pid, name = parts[0], parts[1], parts[-2], parts[-1]
        if sev in ('Critical', 'High', 'Medium', 'Low', 'Info'):
            meta[pid] = dict(severity=sev, cvss='N/A' if cvss in ('N/A', 'Yes', 'No') else cvss, name=name)

# 2) 解析主机块
body = re.sub(r'<(style|script)[^>]*>.*?</\1>', '', s, flags=re.S | re.I)
txt = re.sub(r'<[^>]+>', '\n', body)
lines = [x.strip() for x in re.sub(r'\n\s*\n+', '\n', txt).split('\n') if x.strip()]
ipre = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')
sevset = {'Critical', 'High', 'Medium', 'Low', 'Info'}
hosts, cur, i = {}, None, 0
while i < len(lines):
    l = lines[i]
    if ipre.match(l) and i + 5 < len(lines) and all(re.match(r'^\d+$', x) for x in lines[i + 1:i + 6]):
        cur = l
        hosts.setdefault(cur, [])
        i += 1
        continue
    if cur and re.match(r'^\d{4,6}$', l):
        nm = lines[i + 1] if i + 1 < len(lines) else ''
        if nm and nm not in sevset and nm != '-' and not re.match(r'^[0-9.]+(\*)?$', nm):
            m = meta.get(l, {})
            hosts[cur].append(dict(pid=l, name=nm,
                                   severity=m.get('severity', 'Info'),
                                   cvss=m.get('cvss', 'N/A')))
            i += 2
            continue
    i += 1

key = lambda x: tuple(int(p) for p in x.split('.'))
full = {ip: hosts[ip] for ip in sorted(hosts, key=key)}
json.dump(full, open(os.path.join(outdir, 'full.json'), 'w', encoding='utf-8'),
          ensure_ascii=False, indent=1)

# 3) 插件汇总统计
cnt = collections.Counter()
ips = collections.defaultdict(list)
for ip, items in full.items():
    for it in items:
        cnt[(it['pid'], it['name'], it['severity'], it['cvss'])] += 1
        ips[it['pid']].append(ip)
with open(os.path.join(outdir, 'plugin_summary.txt'), 'w', encoding='utf-8') as f:
    for (pid, nm, sev, cvss), c in sorted(cnt.items(), key=lambda x: (
            {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}[x[0][2]], -x[1])):
        f.write(f'{sev}\t{cvss}\t{pid}\t{c}\t{nm}\n')

print('hosts', len(full), '| plugins', len(cnt), '| meta', len(meta))
bysev = collections.Counter(it['severity'] for v in full.values() for it in v)
print(dict(bysev))
