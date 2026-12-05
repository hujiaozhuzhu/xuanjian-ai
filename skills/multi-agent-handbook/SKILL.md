---
name: multi-agent-handbook
description: 用"共享写作契约 + N 个并行子 agent + 主编装配与门禁"的方式，从零或从零散资料生成大型技术手册/教材/白皮书（10
  章以上）。当用户说"帮我做一本 XX 手册/教程/白皮书""启动三到五个子 agent
  开发这个手册""把这些资料整理成一本手册/工作手册"时使用。适用于安全手册、技术教程、产品白皮书、内部工作手册等长文档。
agent_created: true
---

# 多 agent 并行编写大型手册

## 适用场景

用户给一批零散资料（旧大纲、半成品文档、PDF/DOCX 白皮书）或只有一句需求，要求"做一本手册/教程"，
且明确希望**多个子 agent 并行开发**。目标是产出**一本连贯的书**，不是 N 篇各自为政的文章。

核心洞察：**先定契约、再并行、后装配**。没有共享契约的并行写作，拼起来必然术语打架、风格割裂、重复覆盖。

## 标准流程

### 1. 读素材 + 数字化（PDF 优先）

```python
# 抽取 PDF 全文（PyMuPDF 最快）
import pymupdf
doc = pymupdf.open(pdf_path)
full = "".join(f"\n===== [PAGE {i+1}] =====\n" + p.get_text("text") for i, p in enumerate(doc))
open(out_txt, "w", encoding="utf-8").write(full)
```

未装库时：`python.exe -m venv <env> && <env>/Scripts/pip install pymupdf`（Windows 下 `import fitz` 已弃用，用 `import pymupdf`）。

### 2. 核实关键事实，锁定"事实卡"

手册涉及法规/标准/版本号时，**必须联网核实**，把准确编号与日期写进契约的事实卡，否则子 agent 会杜撰。
（例：GB 44495/44496/44497-2024 发布 2024-08-23、实施 2026-01-01；ISO/SAE 21434:2021 发布 2021-08-31。）

### 3. 写"共享写作契约"（最关键的一步）

落到 `brief/00-共享写作契约.md`，必须包含：
- **定位**：书名、一句话定位、读者画像（会什么/缺什么）、不写给谁
- **风格铁律**：口吻、命令可复制、每步"目标→命令→预期输出→安全边界"、术语首次中英对照、每章小结+自测题
- **P0 禁令**：无 emoji 图标、无紫→粉渐变、无空洞占位文案
- **术语统一表**：全手册强制一致的译名（30+ 条），子 agent 不得自创
- **事实卡**：核实过的编号/日期
- **章节分工表** + 拼装顺序 + 输出文件名约定
- **素材位置**（引用不照抄，注明版权）
- **安全/合规底线**

### 4. 并行 spawn 子 agent

一个 message 内发多个 Agent 调用（general-purpose，`run_in_background: false`），各自读契约 + 素材，只写自己那部分，
输出到一个 `parts/partN-*.md`。指令模板：
> 你是《XX》编写组成员，负责 PartN。**第一步先完整读 `brief/00-共享写作契约.md`**，第二步读素材……
> 你负责：{章节清单}。输出到 {路径}。遵守契约全部风格铁律。写完用一句话回传：路径+行数+覆盖章节。

建议 4–5 个工作流，单工作流 1,500–3,500 行为宜。

### 5. 装配（Python 脚本按 H1 切分后重排）

```python
def split_by_h1(path):
    sections, cur, in_code = {}, None, False
    for ln in open(path, encoding="utf-8"):
        if ln.lstrip().startswith("```"): in_code = not in_code
        if not in_code and re.match(r"^#\s+\S", ln):
            cur = ln.rstrip("\n"); sections[cur] = [ln]   # 标题行本身作为首行！
        else:
            sections.setdefault(cur or "__PRE__", []).append(ln)
    return sections

# 按契约顺序取节，然后用"\n".join 连接（每节先 rstrip("\n")+"\n"，保证边界有换行）
body = "\n".join("".join(sec).rstrip("\n") + "\n" for sec in order)
```
再扫描 body 内的 H1/H2 自动生成目录。

### 6. 门禁（必须全过）

- **emoji 正则**：`[\U0001F300-\U0001F9FF\U00002600-\U000026FF\U00002700-\U000027BF\U0000FE00-\U0000FE0F...]` → 0 命中
- **紫粉渐变 / AI 模板色**：查 `#7c3aed #a855f7 #ec4899 #6366f1 #4f46e5 pink magenta indigo`
- **空洞占位**：`lorem ipsum|welcome to our|todo:|xxxx`（注意 `0xXXXX` 这类合法地址占位要放行）
- **代码围栏配对**：``` 计数必须是偶数
- **章节完整性**：H1 结构核对（前言 + N 章 + 实验 + 附录 齐全）
- HTML 产物：用 `html.parser` 校验标签闭合

## 踩坑清单（血泪）

1. **`split_by_h1` 必须把标题行本身放进该节**，否则所有章节 H1 会丢失（正文和目录都缺标题）。
2. **拼接边界必须保证换行**：上一节末尾若无 `\n`，会把下一节标题粘到行尾（`...**。## 实验3：`）。
3. **grep `^# ` 会误匹配代码块里的 `# 注释`**——统计 H1 时用 `^(#|##) (第[0-9]+章|实验[0-9]|前言|附录)` 这类带语义的锚点。
4. **子 agent 会照抄素材**（尤其 PDF 原文）——契约里必须写明"改写提炼，勿照搬，规避版权"。
5. **法规编号/日期子 agent 会杜撰**——必须由主编核实后写进事实卡。

## 配套脚本（本次沉淀）

- `extract_pdf.py`：PDF→txt
- `gate_scan.py`：emoji/占位/围栏扫描
- `assemble.py`：按 H1 切分 + 重排 + 生成目录
- `final_check.py`：最终质量校验（emoji/粘行/围栏/关键事实计数）

## 可选增值

用户偏好"命令可逐步复制 + 每章小结自测 + 配套自动播放的 Web 可视化"时，额外产出一个**单文件 HTML 导读台**：
章节导航网格 + 知识拓扑（逐条目滑入）+ 学习路线时间轴 + 分层攻击面（逐层滑入）+ 30/60/90 进度条自动增长。
用 CSS 变量做 token，内联 SVG 图标（禁 emoji），渐变只用同色系（禁紫→粉）。

## 交付包的三件套（实战验证）

一本能"上工位"的手册，通常不止一个 md：

1. **合订本 md**（`assemble.py` 装配）——主交付物。
2. **HTML 分册**（`site/build.py`）——每章一页 + 索引页 + 侧栏导航 + 代码块复制 + **手写 SVG 矢量配图**（替换正文的 ASCII 图）。
   - 关键：生成器**按 H1 动态切分 + 幂等（先清空再生成）**，与内容解耦 → 之后任何一章被替换/深挖，直接重跑即可，零改代码。
   - 自检写进 `BUILD-REPORT.md`：页数、断链、emoji、标签闭合、代码块语言错位。
3. **靶场/一键运行包**（`laboratory/`，Docker Compose + `Makefile` + `scripts/`）——让"照着手册做"不必先折腾环境。
   - 最小权限：`cap_drop: ALL` + `cap_add: NET_ADMIN,NET_RAW`，**不要 privileged**；镜像固定 tag，**不用 latest**。
   - 本机若无 Docker：用 `bash -n` 校验所有 .sh + `yaml.safe_load` 校验 compose，并在 README 明确标注"仅静态校验，未运行验证"。

## 续做：局部深挖/扩写的正确姿势

用户说"继续做，深挖第 X 章"时：
- 只 spawn 一个**专章 agent** 输出 `parts/partXb-<主题>v2.md`（H1 与旧章完全一致），主编在 `assemble.py` 里把取源从旧文件换成 v2 文件即可整章替换。
- **不要**让专章 agent 直接改合订本（会与生成器打架）。
- 目标篇幅给明确预期（如"从 780 行扩到 2000+ 行"），并列出**必须覆盖的新增节**（否则只会原地润色）。
- 替换后重跑：`assemble.py` → 再 `site/build.py`。
- 深挖章要重点产出：**判断依据**（怎么区分 A 与 B）、**常见坑表**（现象→根因→解法）、**可勾选检查清单**、**证据/交付模板**。

## 把靶场/部署包真正跑起来（远程 Docker 实测，血泪版）

用户给了远程机器（改脚本上传 + 构建 + 冒烟）。**用 paramiko 而不是 sshpass**（Windows 下最稳）：SFTP 递归上传 + `exec_command` 流式读输出。

**认证失败要立刻停手**：连续几次密码错误会被 sshd/fail2ban 限流甚至封 IP（表现：先是 "Authentication failed"，然后连 TCP banner 都超时）。区分两类不可达——
- **超时** = 被 DROP（封禁/限流）；
- **秒拒 (RST)** = 主机在线但该端口没服务（比如 sshd 挂了）。
用 `连接 22 / 80 / 8080 / 其他已知端口` 做对照就能判断"是网络问题还是服务问题"。

**国内网络适配（几乎必踩）**：`github.com` 与 `registry-1.docker.io` 常直连不通，但 `mirrors.aliyun.com`(PyPI)、`docker.m.daocloud.io`(镜像站)、`ghproxy.net`、`dl.google.com`、`downloads.openwrt.org` 通常可用。写一个幂等的 `adapt-cn.sh`：
1. 用镜像站 `docker pull <mirror>/library/<img>` 再 `docker tag` 成原名（**不重启 docker**，不动 daemon.json，不打扰在跑的其他容器）；
2. 把仓库里"可执行行"的 `https://github.com/` 改走 ghproxy（只改代码行，跳过注释与提示文案）；
3. `pip install` 追加 `-i https://mirrors.aliyun.com/pypi/simple/ --trusted-host ...`；
4. `git config --global url."<proxy>https://github.com/".insteadOf "https://github.com/"`。
**注意**：`.env` 里的值优先于 compose 里的 `${VAR:-default}`，所以**`.env` 也要一起改**，否则改了 Dockerfile 也没用。

**Docker 版本兼容三连坑**：
- 老 `docker-compose`(1.25) 读不了 `version: "3.9"` + `profiles` → 升 1.29.2；
- 1.29.2 与 `docker-py` 7.x 冲突（`kwargs_from_env() ssl_version`）→ `docker-py` 钉 **5.0.3**；
- 1.29.2 + Engine 26 **重建已存在容器**报 `KeyError: 'ContainerConfig'` → 起服务前按 label 清旧容器：`docker rm -f $(docker ps -aq --filter label=com.docker.compose.project=<proj>)`。

**`cap_drop: ALL` 的隐藏后果（最阴的一个）**：容器内 root **没有 CAP_DAC_OVERRIDE**，无法越过权限位写"属主不是 root"的目录。而 bind mount 的宿主目录通常是普通用户建的 → 容器里一律 `Permission denied`。**解法：挂载目录 `chmod 0777`**（在创建目录的函数里做，并写清注释，否则下一个人会把权限改回去）。

**其他实测坑**：`slim` 镜像里 package 名写错会直接 fail（如 PyPI 上是 `ubi_reader` 不是 `ubireader`）；大文件走 ghproxy 只有 ~20 KB/s，**给下载加 `--max-time` 让它快速失败降级**，别让构建挂几小时；宿主端口冲突（8080 被 nginx 占）→ 默认端口避开常见占用；新增 `.env` 键不会自动进老 `.env` → 上传流程加"缺失键合并"。

**冒烟脚本要能"自证"**：让每个检查项输出 `RESULT|<id>|PASS/FAIL/SKIP|<说明>`，最后汇总计数。这样一次 `tail` 就能看出"哪一环断了"，也方便作为环境可用性证据留存。

