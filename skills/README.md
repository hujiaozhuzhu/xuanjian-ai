# Skills 合集

安全攻防（红队/蓝队）、复测与报告生成、文档与效率工具等技能合集。

## 使用方法

把需要的 skill 目录复制到 `~/.workbuddy/skills/`（用户级）或工作区 `.workbuddy/skills/` 下即可被识别调用。

## 内容分组

| 分组 | Skill |
| --- | --- |
| 红队 | red-team-recon / red-team-web / red-team-src / red-team-internal / red-team-post-exploitation / red-team-frontend-reverse / red-team-workflow |
| 蓝队 | blue-team-traceability |
| 复测与报告 | nessus-weakpass-retest / portscan-retest-doc / pentest-report-from-evidence-docx / phishing-email-report-builder |
| 文档与工具 | multi-agent-handbook / docx-to-illustrated-guide / java-audit-skill / search-viewer 等 |
| 其他 | caveman、shannon-pentest、ZenStudio、smart-contract-auditor、xiaosu-academic-ppt-builder、skill_* 等 |

## 硬性规则：客户侧内容禁入

**任何客户侧信息一律禁止写入 skill 内容**（SKILL.md、references、scripts、示例、模板、注释、变量默认值），包括但不限于：

- 客户名 / 客户系统名 / 项目名称
- 真实目标 IP、真实域名、攻击者 IP/域名
- 客户报告、报告编号、扫描导出文件名
- 项目时间戳（扫描时间、报告日期）
- 客户侧弱口令 / 密钥 / 证书 / 登录页代码 / 会话文件
- 客户机器路径、可定位的单位特征（归属地、规模台数等）

示例一律使用脱敏代号：客户名→`target-a`/`target-idc`/`<CLIENT>`，IP→`10.0.0.x`/`x.x.x.x`，关键词→`<关键词>`，编号→`RPT-YYYYMMDD-XXXXXX`，日期→动态生成或 `YYYY-MM-DD`。

**每次新建/修改 skill 后必须做客户指纹扫描（客户名、真实 IP、报告编号、日期串、弱口令样例），零命中才允许提交。**

## 版权声明

部分 skill 来自开源社区/技能市场，版权归原作者所有，保留其原有署名与许可证。若权利人不希望分发，请联系移除。
