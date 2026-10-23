"""业务逻辑测试计划生成器（v6.4）：机检不可能覆盖的部分，交给人但把用例写死。

第三轮复盘里「业务逻辑越权」被列为不可机检项。这个判断我认同——
但「不可机检」不等于「不用交付」。工具能做的是：把**具体到请求级**的
测试用例和判定标准生成出来，让人不再靠临场想。

本模块完全离线：只生成计划文本，不发任何请求。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence


@dataclass
class ManualCase:
    id: str
    title: str
    why: str
    steps: List[str] = field(default_factory=list)
    expect_secure: str = ""
    evidence: str = ""
    risk: str = "中"

    def to_dict(self) -> Dict[str, object]:
        return {
            "id": self.id,
            "title": self.title,
            "why": self.why,
            "steps": list(self.steps),
            "expect_secure": self.expect_secure,
            "evidence": self.evidence,
            "risk": self.risk,
        }


_CASES: Sequence[Dict[str, object]] = (
    {
        "id": "L-01",
        "title": "改价 / 改数量越权",
        "why": "金额与数量由前端提交，服务端若直接采信即可 1 元下单或负数下单。",
        "steps": [
            "正常下单一次，抓取创建订单请求（记录全部字段）。",
            "把 price/amount/total 改为 0.01，重放。",
            "把 quantity 改为 -1，重放。",
            "把 quantity 改为 999999，重放。",
        ],
        "expect_secure": "服务端按商品 ID 重新计价；数量必须为正整数且有上限；越界请求返回 4xx。",
        "evidence": "响应中的订单金额、库存变化、是否生成有效订单号。",
        "risk": "高",
    },
    {
        "id": "L-02",
        "title": "越权访问（IDOR）",
        "why": "对象 ID 可枚举且服务端只校验登录态、不校验归属。",
        "steps": [
            "用账号 A 请求自己的资源（订单/资料/附件），记录 ID。",
            "把 ID 改成相邻值（±1、±100），重放。",
            "再用账号 B 登录，重复请求 A 的 ID。",
        ],
        "expect_secure": "跨账号访问返回 403；ID 不可顺序枚举或做二次校验。",
        "evidence": "返回体是否包含他人数据；响应码是否仍为 200。",
        "risk": "高",
    },
    {
        "id": "L-03",
        "title": "价格/角色字段批量赋值（mass assignment）",
        "why": "注册或改资料接口把请求体整体绑定到实体，可注入 role/isAdmin/balance。",
        "steps": [
            "抓注册/改资料请求。",
            "追加 role=admin、isAdmin=true、balance=99999、status=1 等字段。",
            "重放后查询自身权限与余额。",
        ],
        "expect_secure": "未在白名单的字段被忽略；敏感字段只能服务端赋值。",
        "evidence": "返回体中的角色/余额字段是否被写入。",
        "risk": "高",
    },
    {
        "id": "L-04",
        "title": "重放与幂等",
        "why": "提交类接口无幂等键，重放可重复扣款/重复领券。",
        "steps": [
            "抓取支付/领券/提现请求。",
            "原样重放 5 次（间隔 1 秒）。",
            "检查账户余额与订单表。",
        ],
        "expect_secure": "同一业务单号只生效一次；重复请求返回相同结果或 409。",
        "evidence": "余额变化次数、订单条数、优惠券张数。",
        "risk": "高",
    },
    {
        "id": "L-05",
        "title": "并发竞争（race condition）",
        "why": "余额校验与扣减非原子，并发可超额消费。",
        "steps": [
            "准备余额刚好够一次的账号。",
            "用同一请求在极短时间内并发 10 次（仅限授权环境，注意风控）。",
            "检查最终余额与成功次数。",
        ],
        "expect_secure": "成功次数 = 1；余额不为负；使用行锁/乐观锁/事务。",
        "evidence": "成功响应条数、最终余额、日志中的重复扣减记录。",
        "risk": "高",
    },
    {
        "id": "L-06",
        "title": "验证码/短信接口滥用",
        "why": "验证码发送无频次与图形校验，可短信轰炸或撞码。",
        "steps": [
            "对同一手机号连续请求验证码 10 次，记录间隔限制。",
            "更换手机号但保持同一会话，重复请求。",
            "对验证码字段暴力尝试 20 次（仅限授权环境）。",
        ],
        "expect_secure": "同号 60 秒一次、单日上限；验证码 5 次错误即失效；有图形前置。",
        "evidence": "是否返回 429/图形验证码；短信到达条数。",
        "risk": "中",
    },
    {
        "id": "L-07",
        "title": "登录态与退出失效",
        "why": "退出只清前端 Cookie，服务端会话仍有效；改密后旧会话未失效。",
        "steps": [
            "登录后复制会话 Cookie。",
            "点击退出，再用旧 Cookie 请求需登录接口。",
            "改密后同样用旧 Cookie 重放。",
        ],
        "expect_secure": "退出后旧 Cookie 立即失效；改密后全端会话作废。",
        "evidence": "旧 Cookie 的响应码与数据。",
        "risk": "中",
    },
    {
        "id": "L-08",
        "title": "流程跳跃（跳过前置步骤）",
        "why": "多步流程（下单→支付→回调）可直调最后一步。",
        "steps": [
            "完整走一遍流程，记录每步请求。",
            "直接请求支付回调或确认接口，跳过前置校验。",
            "篡改回调中的状态字段（如 status=paid）。",
        ],
        "expect_secure": "每步都校验前置状态；回调需签名验证且防重放。",
        "evidence": "是否生成有效业务结果；回调验签日志。",
        "risk": "高",
    },
)


def build_logic_plan(
    *,
    base_url: str = "",
    endpoint: str = "",
    param: str = "",
    kinds: Optional[Sequence[str]] = None,
) -> List[ManualCase]:
    """生成测试用例；kinds 为该模块内的用例 ID 过滤（如 ["L-01","L-04"]）。"""
    wanted = set(kinds) if kinds else None
    cases: List[ManualCase] = []
    for raw in _CASES:
        if wanted and raw["id"] not in wanted:
            continue
        case = ManualCase(
            id=str(raw["id"]),
            title=str(raw["title"]),
            why=str(raw["why"]),
            steps=list(raw["steps"]),  # type: ignore[arg-type]
            expect_secure=str(raw["expect_secure"]),
            evidence=str(raw["evidence"]),
            risk=str(raw["risk"]),
        )
        if endpoint:
            case.steps.insert(
                0,
                f"目标接口：{endpoint}"
                + (f"（关注参数 {param}）" if param else "")
                + (f"；站点根 {base_url}" if base_url else ""),
            )
        cases.append(case)
    return cases


def render_plan(cases: Sequence[ManualCase], *, title: str = "业务逻辑人工验证计划") -> str:
    """渲染为 Markdown，可直接贴进报告附录。"""
    lines: List[str] = [f"## {title}", ""]
    if not cases:
        lines.append("（未生成用例）")
        return "\n".join(lines) + "\n"
    lines.append(f"共 {len(cases)} 组用例。这些项**无法机检**，必须在授权环境人工执行并留证据。")
    lines.append("")
    for case in cases:
        lines.append(f"### {case.id} {case.title}（风险：{case.risk}）")
        lines.append("")
        lines.append(f"**为什么**：{case.why}")
        lines.append("")
        lines.append("**步骤**：")
        for index, step in enumerate(case.steps, 1):
            lines.append(f"{index}. {step}")
        lines.append("")
        lines.append(f"**安全预期**：{case.expect_secure}")
        lines.append("")
        lines.append(f"**留证要求**：{case.evidence}")
        lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("执行纪律：只在自己资产或书面授权范围内测试；涉及余额/库存/短信的用例")
    lines.append("必须先在测试环境验证，生产环境需先与业务方约定回滚方案。")
    return "\n".join(lines) + "\n"


__all__ = [
    "ManualCase",
    "build_logic_plan",
    "render_plan",
]
