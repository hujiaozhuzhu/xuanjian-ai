"""登录口前端 JS 审计检查单强制门禁。

来源：《玄鉴（fp_sentinel v3.1.0）使用过程与体验复盘》P0-3。
复盘中最痛的流程事故是「人工漏报近一半、靠用户两次纠偏」——首轮漏掉的
硬编码、MD5、隐藏域信任、免登录端点、双路径不一致，全部是登录口高频项。
根因是检查单被后置、依赖审计师当天状态。

本模块把复盘附录沉淀的 24 项检查单固化为机器可校验门禁：
- 报告生成前必须逐项给出结论；
- 每项状态只能是「已查-存在 / 已查-不存在 / 不适用-原因」之一；
- 「已查-存在」必须附带证据引用；「不适用」必须写明原因；
- 任一项缺失或不合规 → fail-closed，不得出报告。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

CHECKLIST_VERSION = "auth-frontend-checklist-v1"

# 允许的状态取值（严格枚举，禁止自由发挥）
STATUS_FOUND = "已查-存在"
STATUS_ABSENT = "已查-不存在"
STATUS_NA = "不适用-原因"
ALLOWED_STATUSES = (STATUS_FOUND, STATUS_ABSENT, STATUS_NA)


@dataclass(frozen=True)
class ChecklistItem:
    """单条检查项定义。"""

    item_id: str
    group: str
    title: str
    criteria: str

    def as_dict(self) -> Dict[str, str]:
        return {
            "item_id": self.item_id,
            "group": self.group,
            "title": self.title,
            "criteria": self.criteria,
        }


def _i(item_id: str, group: str, title: str, criteria: str) -> ChecklistItem:
    return ChecklistItem(item_id=item_id, group=group, title=title, criteria=criteria)


# ── 24 项检查单（与复盘附录一致，分为 A~E 五组） ──
CHECKLIST_ITEMS: List[ChecklistItem] = [
    # A. 危险 sink 与注入（7）
    _i("A1", "A.危险sink与注入", "eval/动态执行",
       "eval / new Function / setTimeout(字符串) / globalEval 是否存在可控入参"),
    _i("A2", "A.危险sink与注入", "DOM 拼接 sink",
       ".html()/.append()/.after()/.before()/$('<...>') 是否拼接可控值（DOM XSS）"),
    _i("A3", "A.危险sink与注入", "跳转类 sink",
       "location.href/assign/open 是否取可控值（javascript: 伪协议、开放重定向）"),
    _i("A4", "A.危险sink与注入", "postMessage/write/innerHTML",
       "postMessage 是否校验来源；document.write / innerHTML 是否可控"),
    _i("A5", "A.危险sink与注入", "URL 类 source 追踪",
       "hash/search/referrer/name/URL 等 source 是否被追踪到 sink"),
    _i("A6", "A.危险sink与注入", "服务端回显点",
       "错误信息、用户名回填、u 参数等服务端回显点与输出编码"),
    _i("A7", "A.危险sink与注入", "原型污染",
       "$.extend 深拷贝合并可控 JSON 等原型污染路径"),

    # B. 密码学（5）
    _i("B1", "B.密码学", "自研/古董加密",
       "是否自研加密或使用古董库、无填充/确定性加密（教科书 RSA）"),
    _i("B2", "B.密码学", "弱散列口令",
       "MD5/SHA1 是否用于口令、是否无盐、是否存在 pass-the-hash"),
    _i("B3", "B.密码学", "ECB/固定IV/硬编码密钥",
       "ECB、固定/空 IV、硬编码密钥（含注释行）、密钥服务端明文回传"),
    _i("B4", "B.密码学", "不安全随机数",
       "Math.random/Date 是否用于生成令牌/密钥/指纹"),
    _i("B5", "B.密码学", "组件 CVE 与可达性",
       "组件版本 CVE + 业务调用面可达性（前端 SCA 结论复核）"),

    # C. 认证与授权（6）
    _i("C1", "C.认证与授权", "可篡改 DOM 决策",
       "action 动态化/取隐藏域；公钥、开关、锁定阈值是否取自可篡改 DOM"),
    _i("C2", "C.认证与授权", "注释掉的校验/多路径",
       "校验/加密/绑定代码是否被注释；多登录路径安全控制是否一致"),
    _i("C3", "C.认证与授权", "验证码强度",
       "验证码是否服务端强制、secretKey 来源、是否一次性 token、crossDomain"),
    _i("C4", "C.认证与授权", "敏感端点",
       "敏感端点提取（reset/password/no-login/force/admin）并黑盒验证"),
    _i("C5", "C.认证与授权", "纯客户端门禁",
       "纯客户端门禁（checkbox、遮罩 display）是否被当作安全控制"),
    _i("C6", "C.认证与授权", "令牌存储",
       "记住我、localStorage/cookie 令牌、Secure/HttpOnly/SameSite 属性"),

    # D. 信息泄露与供应链（3）
    _i("D1", "D.信息泄露与供应链", "console/注释泄露",
       "console 打印开关/密钥/标识；注释中的组织、接口、账号、历史逻辑"),
    _i("D2", "D.信息泄露与供应链", "第三方资源",
       "第三方默认 baseUrl、SRI、CSP 有效性"),
    _i("D3", "D.信息泄露与供应链", "外泄面",
       "sourcemap 外泄、调试接口、测试账号、内网 IP/域名"),

    # E. 流程与证据（3）
    _i("E1", "E.流程与证据", "认证数据流图",
       "认证数据流图 + 多路径控制矩阵是否产出"),
    _i("E2", "E.流程与证据", "黑盒验证矩阵",
       "黑盒验证矩阵（请求构造/判定标准/升降级条件）是否产出"),
    _i("E3", "E.流程与证据", "结论六件套",
       "每结论六件套：行号证据、复现、影响、CVSS 依据、修复 diff、取证状态"),
]

CHECKLIST_INDEX = {item.item_id: item for item in CHECKLIST_ITEMS}


def build_template() -> Dict[str, Any]:
    """生成待填写的检查单模板（JSON 可序列化）。"""
    return {
        "checklist_version": CHECKLIST_VERSION,
        "item_count": len(CHECKLIST_ITEMS),
        "allowed_statuses": list(ALLOWED_STATUSES),
        "instructions": (
            "逐项填写 status。已查-存在 必须填 evidence_ref（finding id 或 file:line）；"
            "不适用-原因 必须填 reason；缺项或不合规将 fail-closed。"
        ),
        "items": [
            {**item.as_dict(), "status": "", "evidence_ref": "", "reason": "", "note": ""}
            for item in CHECKLIST_ITEMS
        ],
    }


def validate_checklist(payload: Union[str, Path, Dict[str, Any], List[Dict[str, Any]]]) -> Tuple[bool, List[str], List[str]]:
    """校验检查单。

    Returns:
        (ok, errors, missing_item_ids)
    """
    errors: List[str] = []
    missing: List[str] = []

    data = _load_payload(payload)
    if data is None:
        return False, ["检查单无法解析为 JSON 对象"], [i.item_id for i in CHECKLIST_ITEMS]

    version = data.get("checklist_version")
    if version and version != CHECKLIST_VERSION:
        errors.append(f"检查单版本不匹配: {version} != {CHECKLIST_VERSION}")

    raw_items = data.get("items")
    if not isinstance(raw_items, list):
        return False, ["检查单缺少 items 数组"], [i.item_id for i in CHECKLIST_ITEMS]

    by_id: Dict[str, Dict[str, Any]] = {}
    for entry in raw_items:
        if isinstance(entry, dict) and entry.get("item_id"):
            by_id[str(entry["item_id"])] = entry

    for item in CHECKLIST_ITEMS:
        entry = by_id.get(item.item_id)
        if entry is None:
            missing.append(item.item_id)
            continue
        status = (entry.get("status") or "").strip()
        if status not in ALLOWED_STATUSES:
            errors.append(
                f"{item.item_id}({item.title}): 状态非法或未填写 '{status}'，"
                f"只能是 {list(ALLOWED_STATUSES)}"
            )
            continue
        if status == STATUS_FOUND and not (entry.get("evidence_ref") or "").strip():
            errors.append(f"{item.item_id}({item.title}): 已查-存在 必须提供 evidence_ref")
        if status == STATUS_NA and not (entry.get("reason") or "").strip():
            errors.append(f"{item.item_id}({item.title}): 不适用 必须提供 reason")

    extra = set(by_id) - set(CHECKLIST_INDEX)
    if extra:
        errors.append(f"检查单包含未知条目: {sorted(extra)}")

    ok = not errors and not missing
    return ok, errors, missing


def _load_payload(payload: Union[str, Path, Dict[str, Any], List[Dict[str, Any]]]) -> Optional[Dict[str, Any]]:
    if isinstance(payload, dict):
        return payload
    if isinstance(payload, list):
        return {"items": payload}
    try:
        path = Path(str(payload))
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return None
