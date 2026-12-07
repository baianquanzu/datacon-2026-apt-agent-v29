"""Agent：手写 ReAct loop + LLM 调用 + 上下文压缩 + 软超时。

单场景分析入口是 :func:`analyze_scenario`。LLM 走 OpenAI 兼容接口，
模型/密钥从环境变量读取，思考强度分「探索/精判」两档（Q2）。
"""

from __future__ import annotations

import json
import os
import urllib.request
import urllib.error
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

from . import attck_kb, brief, etl, prompts, tools

# ---- 参数（Q3/Q4/Q7）----
MAX_TURNS = 48
# 多 Agent 分工：每组一个独立 Agent，专注各自的战术，最后合并
TACTIC_GROUPS = [
    ["TA0002", "TA0003", "TA0004", "TA0005"],
    ["TA0001", "TA0006", "TA0008", "TA0011"],
    ["TA0007", "TA0009", "TA0010", "TA0112", "TA0040"],
]
GROUP_TURNS = 20  # 每个分组 Agent 的轮数
N_SAMPLES = 2          # Self-Consistency：每场景独立采样次数
_SAMPLE_TEMPS = [0.1, 0.6]  # 每次采样温度（多样性）                 # 每场景最多工具调用轮数
MID_CHECKPOINT = 30            # 中途催促提交的轮次（早于压缩，避免早期发现被丢弃后交空）
COMPACT_TOKENS = 40_000        # 上下文压缩阈值（token 估算）
SCENARIO_TIMEOUT = 1800.0       # 单场景软超时（秒），10 分钟
LLM_CALL_TIMEOUT = 120.0       # 单次 LLM 调用超时（秒）
REASONING_EXPLORE = "medium"   # 探索档思考强度（deepseek 思考模式，需透传 reasoning_content）
REASONING_JUDGE = "high"     # 精判档思考强度
EXPLORE_FRACTION = 0.7         # 前 70% 轮用探索档，之后用精判档

_OPENAI_BASE_URL = os.environ.get("OPENAI_BASE_URL", "")
_OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
_raw_models = os.environ.get("OPENAI_MODEL", "[]").strip()
try:
    _MODELS = json.loads(_raw_models) if _raw_models else []
except json.JSONDecodeError:
    _MODELS = _raw_models  # 非 JSON（如纯模型名 "deepseek-flash"）当作单个模型名
if not isinstance(_MODELS, list):
    _MODELS = [_MODELS] if _MODELS else []

_client = None

_DEBUG = os.environ.get("AGENT_DEBUG", "").strip() in ("1", "true", "yes")
_LOG_DIR = os.environ.get("AGENT_LOG_DIR", "").strip()
_COMPACT_MODE = os.environ.get("COMPACT_MODE", "summary").strip().lower()  # summary=带引用摘要 / drop=直接丢弃
_EXPLORE_MODELS = [
    m.strip() for m in os.environ.get("EXPLORE_MODEL", "deepseek-v4.1-flash,glm-5.3-flash,hy4-flash,glm-5.3,hy4,deepseek-v4-pro").split(",") if m.strip()
]
_JUDGE_MODELS = [
    m.strip() for m in os.environ.get("JUDGE_MODEL", "glm-5.3,deepseek-v4-pro,hy4,deepseek-v4.1-flash,glm-5.3-flash,hy4-flash").split(",") if m.strip()
]
_PREFERRED_MODELS = [
    m.strip() for m in os.environ.get("PREFERRED_MODEL", "deepseek-v4-pro,deepseek-v4.1-flash,glm-5.3,hy4,glm-5.3-flash,hy4-flash").split(",") if m.strip()
]
_PRICES = {
    "deepseek-v4-pro": (9, 27),
    "deepseek-v4.1-flash": (2, 8),
    "glm-5.3": (8, 28),
    "glm-5.3-flash": (0.8, 2.8),
    "hy4": (6, 18),
    "hy4-flash": (0.5, 2),
}
_BUDGET_YUAN = float(os.environ.get("BUDGET_YUAN", "50.0"))
_usage_lock = threading.Lock()
_usage = {"spent": 0.0, "prompt": 0, "completion": 0}

_ID_RE = re.compile(r"\bpr-[0-9a-f]{16,32}\b", re.IGNORECASE)


def _faf0d82b17a(model: str, prompt_tokens: int, completion_tokens: int) -> None:
    ip, op = _PRICES.get(model, (2, 8))
    with _usage_lock:
        _usage["spent"] += (ip * prompt_tokens + op * completion_tokens) / 1_000_000
        _usage["prompt"] += prompt_tokens
        _usage["completion"] += completion_tokens


def _f706932a5cb() -> float:
    with _usage_lock:
        return max(0.0, _BUDGET_YUAN - _usage["spent"])


_log_tls = threading.local()


def _f9ad0f70bec(msg: str) -> None:
    if not _DEBUG:
        return
    print(msg, file=sys.stderr, flush=True)
    fh = getattr(_log_tls, "file", None)
    if fh is not None:
        fh.write(msg + "\n")
        fh.flush()


def _fad58aaf00b() -> str:
    if _MODELS:
        # 优先按 PREFERRED_MODEL 顺序选（逗号分隔），不依赖平台列表顺序
        for preferred in _PREFERRED_MODELS:
            if preferred in _MODELS:
                return preferred
        return _MODELS[0]
    return _PREFERRED_MODELS[0] if _PREFERRED_MODELS else "deepseek-v4.1-flash"


def _f0819578bd2(preferred: list[str]) -> str:
    """从平台模型列表中按偏好顺序选一个；都无则回退 _get_model。"""
    for m in preferred:
        if m in _MODELS:
            return m
    return _fad58aaf00b()


def _f5c534ebf03(messages: list[dict], *, tools=None, temperature=0.1, reasoning_effort=None, model=None) -> dict:
    """用内置 urllib 调 OpenAI 兼容接口，返回 choices[0].message（dict）。

    支持模型降级：首选模型失败（如不支持 function calling）时，按优先级依次尝试下一个可用模型；
    每个模型先带 reasoning_effort，失败再去掉 reasoning_effort 重试一次。
    """
    base = (_OPENAI_BASE_URL or "").rstrip("/")
    url = base if base.endswith("/chat/completions") else base + "/chat/completions"

    def _f56cabfdda1(data: bytes) -> dict:
        req = urllib.request.Request(
            url, data=data,
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer " + (_OPENAI_API_KEY or "sk-dummy")},
            method="POST")
        with urllib.request.urlopen(req, timeout=LLM_CALL_TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8"))

    # 候选模型：优先列表 ∩ 平台列表，兜底用平台列表原顺序
    candidates = [model] if model else ([m for m in _PREFERRED_MODELS if m in _MODELS] or list(_MODELS) or list(_PREFERRED_MODELS))
    last_err: Exception | None = None
    for model in candidates:
        payload: dict[str, Any] = {"model": model, "messages": messages, "temperature": temperature}
        if tools:
            payload["tools"] = tools
        if reasoning_effort:
            payload["reasoning_effort"] = reasoning_effort
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            doc = _f56cabfdda1(body)
            u = doc.get("usage") or {}
            _faf0d82b17a(payload["model"], u.get("prompt_tokens", 0), u.get("completion_tokens", 0))
            return doc["choices"][0]["message"]
        except Exception as e:
            last_err = e
            if reasoning_effort:
                # 网关不支持 reasoning_effort 时，去掉后重试一次（同一模型）
                payload.pop("reasoning_effort", None)
                try:
                    doc = _f56cabfdda1(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
                    u = doc.get("usage") or {}
                    _faf0d82b17a(payload["model"], u.get("prompt_tokens", 0), u.get("completion_tokens", 0))
                    return doc["choices"][0]["message"]
                except Exception as e2:
                    last_err = e2
            # 换下一个模型重试
            continue
    raise (last_err if last_err is not None else RuntimeError("no model available"))


# ---- 工具 schema ----
_RUN_SQL_TOOL = {
    "type": "function",
    "function": {
        "name": "run_sql",
        "description": "对日志数据库执行只读 SQL 查询，返回前 100 行 + 总行数。",
        "parameters": {
            "type": "object",
            "properties": {"sql": {"type": "string", "description": "SQL 查询语句"}},
            "required": ["sql"],
        },
    },
}
_LOOKUP_TOOL = {
    "type": "function",
    "function": {
        "name": "lookup_attck",
        "description": "按需加载某个 ATT&CK 战术(TA)的知识：常见技术形态、日志特征与示例 SQL。参数可填 TA 编号(如 TA0005)或技术关键词(如 持久化、DLL 侧加载)。",
        "parameters": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": "TA 编号(TA0001~TA0112)或技术关键词"}},
            "required": ["query"],
        },
    },
}
_SUBMIT_TOOL = {
    "type": "function",
    "function": {
        "name": "submit_answer",
        "description": "提交最终答案（调用即结束分析）。",
        "parameters": {
            "type": "object",
            "properties": {
                "ta_physical_ids": {
                    "type": "object",
                    "description": "ATT&CK 战术编号(如 TA0002)到证据 id 列表的映射",
                },
                "physical_id_set": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "判定为攻击的全部记录 id",
                },
            },
            "required": ["ta_physical_ids", "physical_id_set"],
        },
    },
}
_TOOLS = [_RUN_SQL_TOOL, _LOOKUP_TOOL, _SUBMIT_TOOL]


# ---- 上下文压缩 ----
def _fe48bc909c7(messages: list[dict]) -> int:
    return sum(len(json.dumps(m, ensure_ascii=False)) for m in messages) // 3


def _f5371538cf4(messages: list[dict], limit: int = 300) -> list[str]:
    """从历史消息里抽取所有出现过的 pr-xxx 记录 id（代码侧保底线索）。
    用于压缩后的最终提交提示，避免模型因上下文丢失而交空。"""
    ids: list[str] = []
    seen: set[str] = set()
    # 跳过 system(0) 与 user 简报(1)，只统计 agent 自己查询结果里出现的 id
    for m in messages[2:]:
        content = m.get("content")
        if isinstance(content, str):
            for mid in _ID_RE.findall(content):
                if mid not in seen:
                    seen.add(mid)
                    ids.append(mid)
    return ids[:limit]


def _f34c3345cd8(messages: list[dict]) -> list[dict]:
    """旧策略：直接丢弃最旧的 tool 结果，保留 system+user 与最近若干轮。"""
    if len(messages) <= 4:
        return messages
    keep_tail = max(8, len(messages) // 2)
    kept = messages[:2] + messages[-keep_tail:]
    i = 2
    while i < len(kept) and kept[i].get("role") == "tool":
        i += 1
    if i > 2:
        kept = kept[:2] + kept[i:]
    _f9ad0f70bec(f"  [compact] drop 模式：保留 {len(kept)} 条")
    return kept


def _faf93b2fa06(messages: list[dict]) -> list[dict]:
    """确定性压缩：把被丢弃的中间消息里所有含 pr-xxx 的行与 SQL 原样抽出，
    组成「线索快照」，绝不经过 LLM 再加工（避免摘要幻觉成“无命中”）。"""
    # 定位持久头部：system(0)、user(1)、以及已有的 [探索摘要](2)
    head_end = 2
    previous_summary = ""
    if len(messages) > 2:
        c = messages[2].get("content")
        if isinstance(c, str) and c.startswith("[线索快照]"):
            previous_summary = c
            head_end = 3
    if len(messages) <= head_end + 8:
        return messages
    keep_tail = max(10, len(messages) // 3)
    head = messages[:2]
    middle = messages[head_end:-keep_tail]
    tail = messages[-keep_tail:]
    lines: list[str] = []
    for m in middle:
        content = m.get("content")
        if isinstance(content, str):
            for line in content.splitlines():
                if _ID_RE.search(line):
                    lines.append(line.strip()[:240])
        for tc in m.get("tool_calls") or []:
            fn = tc.get("function", {}) or {}
            name = fn.get("name")
            args = fn.get("arguments") or ""
            if name == "run_sql":
                try:
                    sql = json.loads(args).get("sql", "")
                except Exception:
                    sql = args
                lines.append("SQL: " + sql[:160])
            elif name == "submit_answer":
                lines.append("已提交: " + args[:300])
    # 合并旧快照里的 pr- 行，避免旧发现被丢
    if previous_summary:
        for line in previous_summary.splitlines():
            if _ID_RE.search(line):
                lines.append(line.strip()[:240])
    uniq = list(dict.fromkeys(lines))
    snapshot = ("[线索快照] 以下是你此前查询实际看到的记录行与查询语句（原样保留，"
                "含全部 pr-xxx 候选 id，不得凭记忆判为无命中）：\n" + "\n".join(uniq[-500:]))
    _f9ad0f70bec(f"  [compact] 确定性压缩 {len(middle)} 条 -> 快照 {len(uniq)} 行")
    if uniq:
        head = head + [{"role": "user", "content": snapshot}]
    # 去掉 tail 开头成为孤儿的 tool 消息（其对应 assistant.tool_calls 已被压缩掉）
    i = 0
    while i < len(tail) and tail[i].get("role") == "tool":
        i += 1
    tail = tail[i:]
    return head + tail


def _fe8ef3cbb40(messages: list[dict]) -> list[dict]:
    if _COMPACT_MODE == "drop":
        return _f34c3345cd8(messages)
    return _faf93b2fa06(messages)


# ---- LLM 一次调用 ----
def _f6228f075df(messages: list[dict], reasoning_effort: str, model=None, temperature=0.1):
    return _f5c534ebf03(messages, tools=_TOOLS, temperature=temperature, reasoning_effort=reasoning_effort, model=model)


_SUMMARIZE_SYSTEM = (
    "你是安全调查记录压缩器。当前调查目标：识别攻击证据、标注 ATT&CK 战术、排除正常运维活动。\n"
    "把新的工具查询记录压缩进「探索摘要」，避免重复已有的摘要内容，只补充新发现。\n"
    "必须保留：\n"
    "1. 候选/已确认的攻击物理记录 id（pr-xxx 形式）及其对应行为或战术；\n"
    "2. 关键实体：主机、进程/文件路径、IP、账号；\n"
    "3. 已排查并排除的方向和具体线索（如哪些进程/文件/IP 判定为正常运维，避免重复排查或误报）；\n"
    "4. 待查的关键线索。\n"
    "不要复述原始 SQL 或完整查询结果，只保留事实与 id。用中文，尽量简短（300 字以内）。"
)


def _fce8fc92ce6(messages_to_compress: list[dict], previous_summary: str = "") -> str:
    """上下文感知摘要（策略五）：把旧 tool 结果压缩，保留 id 与关键实体；LLM 失败时降级为拼接。"""
    if not messages_to_compress:
        return previous_summary
    parts: list[str] = []
    for m in messages_to_compress:
        role = m.get("role", "")
        content = m.get("content")
        if isinstance(content, str) and content:
            parts.append(f"[{role}] {content[:2000]}")
        for tc in m.get("tool_calls") or []:
            fn = tc.get("function", {})
            parts.append(f"[{role}.tool_call {fn.get('name')}] {fn.get('arguments', '')[:600]}")
    raw = "\n".join(parts)[:30000]
    user_content = (
        (f"已有的探索摘要（避免重复，只补充新发现）：\n{previous_summary}\n\n" if previous_summary else "")
        + f"新的工具记录：\n{raw}"
    )
    try:
        msg = _f5c534ebf03(
            [{"role": "system", "content": _SUMMARIZE_SYSTEM},
             {"role": "user", "content": user_content}],
            temperature=0.0)
        return msg.get("content") or previous_summary
    except Exception as e:
        _f9ad0f70bec(f"  摘要失败，降级为拼接: {e}")
        fallback = "\n".join(parts)[:4000]
        return f"{previous_summary}\n{fallback}".strip() if previous_summary else fallback


def _f4b9feefe79(msg: Any) -> dict:
    if isinstance(msg, dict):
        return dict(msg)
    d: dict[str, Any] = {"role": "assistant", "content": getattr(msg, "content", None)}
    extra = getattr(msg, "model_extra", None) or {}
    rc = extra.get("reasoning_content") if isinstance(extra, dict) else None
    if rc:
        d["reasoning_content"] = rc
    tcs = getattr(msg, "tool_calls", None)
    if tcs:
        d["tool_calls"] = [
            {
                "id": tc.id,
                "type": tc.type,
                "function": {"name": tc.function.name, "arguments": tc.function.arguments},
            }
            for tc in tcs
        ]
    return d


# ---- 存在性校验（代码侧，Q1 的「格式校验」扩展）----
def _f04394825d9(con, ids: list[str]) -> list[str]:
    if not ids:
        return []
    placeholders = ",".join(["?"] * len(ids))
    existing = {
        r[0]
        for r in con.execute(f"SELECT id FROM events WHERE id IN ({placeholders})", ids).fetchall()
    }
    return [i for i in ids if i in existing]


def _f17c70398ee(con, prediction: dict[str, Any]) -> dict[str, Any]:
    """代码侧兜底：容错规范化预测。非法 TA / 空证据 / 不存在的 ID 一律剔除，绝不抛异常。"""
    if not isinstance(prediction, dict):
        prediction = {}
    raw_ta = prediction.get("ta_physical_ids")
    if not isinstance(raw_ta, dict):
        raw_ta = {}
    raw_ids = prediction.get("physical_id_set")
    if not isinstance(raw_ids, list):
        raw_ids = []

    id_set = list(dict.fromkeys(x for x in raw_ids if isinstance(x, str) and x))
    id_set = _f04394825d9(con, id_set)

    ta: dict[str, list[str]] = {}
    for tactic, raw in raw_ta.items():
        if not isinstance(tactic, str) or not re.fullmatch(r"TA\d{4}", tactic):
            continue
        vals = raw if isinstance(raw, list) else [raw]
        vals = [v for v in vals if isinstance(v, str) and v]
        vals = _f04394825d9(con, list(dict.fromkeys(vals)))
        if vals:
            ta[tactic] = vals
    return {"ta_physical_ids": ta, "physical_id_set": id_set}


# ---- 单场景分析 ----
def _f2e6a64ffef(name: str, con: Any) -> dict[str, Any]:
    """在已建好的数据库连接上运行 Agent loop，返回预测 dict。开启 AGENT_DEBUG 且设置 AGENT_LOG_DIR 时写场景日志。"""
    fh = None
    if _DEBUG and _LOG_DIR:
        log_dir = Path(_LOG_DIR)
        log_dir.mkdir(parents=True, exist_ok=True)
        safe_name = re.sub(r"[^\w.-]+", "_", name)
        ts = time.strftime("%Y%m%d-%H%M%S")
        fh = open(log_dir / f"{safe_name}-{ts}.log", "w", encoding="utf-8")
        _log_tls.file = fh
    try:
        results = [_f27b872c56e(name, con, temperature=0.1, focus_tactics=grp)
                   for grp in TACTIC_GROUPS]
        merged = _fc89d68a439(results)
        result, _added = _f9682172dcc(con, merged)
        if _f706932a5cb() > 0.3:
            result = _f3006387140(con, result)
        if _f706932a5cb() > 0.3 and result.get("physical_id_set"):
            result = _f2d63505c49(con, result)
        return result
    finally:
        if fh is not None:
            fh.close()
            _log_tls.file = None


def _f9682172dcc(con, prediction: dict) -> dict:
    """代码层关联扩展（实体关系链版）：从高置信的 ta_physical_ids 锚点出发，
    按进程实例 GUID（ecar objectID / sysmon ProcessGuid）沿「派生/执行/网络」关系
    补进相关记录，替代不可靠的 host+pid 关联。

    关系与依据（对齐 ATT&CK 实体关系链：账户→进程→文件→IP）：
    - guid=G      该实例自身（PROCESS CREATE/TERMINATE，或作为目标的 OPEN 等）
    - guid=P      父实例身份（pguid 指向的 PROCESS 记录）
    - host+pid+image_path ±15min  无 GUID 的 FLOW/REGISTRY 网络与注册表证据，
      用「同主机+同 pid+同 image_path」收紧，避免 PID 复用误扩。

    保守性：不做 pguid=G 的子进程整树扩散（交互式 shell 会带出大量无关子进程），
    只在锚点实例自身、其父、以及同镜像网络/注册表证据这三层扩展。
    """
    raw_ta = prediction.get("ta_physical_ids", {}) if isinstance(prediction, dict) else {}
    anchor_ids: list[str] = []
    for vals in raw_ta.values():
        for v in (vals if isinstance(vals, list) else [vals]):
            if isinstance(v, str) and v and v not in anchor_ids:
                anchor_ids.append(v)
    if not anchor_ids:
        return prediction
    placeholders = ",".join(["?"] * len(anchor_ids))
    try:
        rows = con.execute(
            f"SELECT host, guid, pguid, pid, ts, image_path, source FROM events WHERE id IN ({placeholders})",
            anchor_ids).fetchall()
    except Exception:
        return prediction
    base_ids = set(prediction.get("physical_id_set", []) if isinstance(prediction, dict) else [])
    expanded = set(base_ids)
    for host, guid, pguid, pid, ts, image_path, source in rows:
        if not host:
            continue
        # ecar 的 objectID/actorID 唯一标识进程实例，可精确扩展生命周期与父进程；
        # sysmon 的 ProcessGuid 在 busy 进程上会被成百上千事件共享，这里不做 guid 扩展，
        # 避免把同一进程的网络/注册表/DNS 事件整批误扩进来。
        if source == "ecar" and guid:
            for (rid,) in con.execute(
                    "SELECT id FROM events WHERE host=? AND guid=? AND object='PROCESS'",
                    (host, guid)).fetchall():
                expanded.add(rid)
        if source == "ecar" and pguid:
            for (rid,) in con.execute(
                    "SELECT id FROM events WHERE host=? AND guid=? "
                    "AND object='PROCESS' AND action='CREATE'",
                    (host, pguid)).fetchall():
                expanded.add(rid)
        # 无 actorID 的 FLOW/REGISTRY 网络证据：同 host+pid+image_path ±15min（精确）
        if pid and image_path and ts is not None:
            for (rid,) in con.execute(
                    "SELECT id FROM events WHERE host=? AND pid=? AND image_path=? "
                    "AND ts BETWEEN ? AND ?",
                    (host, pid, image_path, ts - 900000, ts + 900000)).fetchall():
                expanded.add(rid)
    added = sorted(expanded - base_ids)
    return {**prediction, "physical_id_set": sorted(expanded)}, added


def _fc89d68a439(results: list[dict]) -> dict:
    """Self-Consistency 合并：physical_id_set 取并集，ta 按顺序去重合并（每战术前 3）。"""
    ids: list[str] = []
    seen: set[str] = set()
    for r in results:
        for pid in r.get("physical_id_set", []) if isinstance(r, dict) else []:
            if pid and pid not in seen:
                seen.add(pid)
                ids.append(pid)
    ta: dict[str, list[str]] = {}
    for r in results:
        raw_ta = r.get("ta_physical_ids", {}) if isinstance(r, dict) else {}
        for tactic, vals in raw_ta.items():
            if not isinstance(tactic, str):
                continue
            values = vals if isinstance(vals, list) else [vals]
            bucket = ta.setdefault(tactic, [])
            for v in values:
                if v and v not in bucket and len(bucket) < 3:
                    bucket.append(v)
    return {"ta_physical_ids": ta, "physical_id_set": ids}


_CONSOLIDATE_SYSTEM = (
    "你是安全分析定稿员。多路调查 Agent 已经各自提交了一批攻击候选记录（id + 关键字段），"
    "现在由你做最终高精度定稿。误报的代价极高（每多报一条正常记录都会显著扣分），宁缺毋滥。\n"
    "任务：\n"
    "1. 对每条确认属于本次攻击的记录，按行为映射到正确的 ATT&CK 战术（TA 编号）；\n"
    "2. 剔除不属于攻击的（正常运维/部署/无关并发/孤立且解释不清的可疑行为）记录；\n"
    "3. 输出最终 JSON。\n\n"
    "TA 速查：TA0001 初始访问；TA0002 执行；TA0003 持久化；TA0004 提权；TA0005 规避/隐蔽；"
    "TA0006 凭据访问；TA0007 发现；TA0008 横向移动；TA0009 收集；TA0010 渗出；"
    "TA0011 命令控制；TA0040 影响；TA0112 资源开发。\n"
    "判别要点（务必遵守）：\n"
    "- 进程外联到非内网 IP（尤其裸 IP + 自签名 CN=IP 证书）= TA0011 命令控制，不是 TA0010 渗出；"
    "只有明显的大流量数据外传/上传才是 TA0010。\n"
    "- 非常规路径工具落地并反复执行（如 /usr/local/bin/xxx、/tmp/xxx）= TA0003 持久化或 TA0112 资源开发，"
    "不是 TA0009 收集；收集是归档/导出数据。\n"
    "- 攻击是「链」而非孤点：优先保留能串成链的记录——同主机同账号、进程父子 guid、"
    "进程→外联 IP、登录→派生的进程、文件被进程写入等；孤立出现、无法与其它记录构成攻击链的"
    "可疑行为（如例行管理操作、系统自带进程的正常 lsass/注册表活动）默认剔除。\n"
    "- 记录既可解释为正常运维又可解释为攻击时，一律剔除（四要素中 attack meaning 说不清就不收）。\n"
    "- 同一记录可同时支持多个 TA，可分别引用。\n"
    "- 不确定战术归属的攻击记录，可只放入 physical_id_set，不要硬塞进某个 TA。\n"
    "- 同一行为被多个来源（ecar / security / sysmon / zeek）分别记录时，它们是各自独立的物理记录，"
    "都要保留（只去掉完全相同的 id，不因语义重复而删掉其它来源的对应记录）。\n"
    "每个 TA 最多给 3 条证据，按直接支持力度排序。ta_physical_ids 里的 id 必须也出现在 physical_id_set 里。"
    "只输出 JSON，形如：\n"
    '{"ta_physical_ids": {"TA0002": ["pr-..."], ...}, "physical_id_set": ["pr-...", ...]}'
)


def _f3006387140(con, result: dict) -> dict:
    """合并后的最终定稿：把 3 组结果的所有记录一次性交给 judge 重新映射战术并剔误报。
    解决多 Agent 各自对同一批记录的战术映射不一致（如把 C2 映射成渗出、把工具落地映射成收集）。"""
    ids = result.get("physical_id_set", []) if isinstance(result, dict) else []
    if not ids:
        return result
    ids = list(dict.fromkeys(ids))
    placeholders = ",".join(["?"] * len(ids))
    try:
        rows = con.execute(
            f"SELECT id, source, host, ts, object, action, principal, pid, image_path, "
            f"command_line, file_path, src_ip, dst_ip, dst_port, proto, guid, pguid "
            f"FROM events WHERE id IN ({placeholders})", ids).fetchall()
    except Exception:
        return result
    if not rows:
        return result
    # 当前分组给的映射作为弱提示（模型可修正）
    hint = []
    for t, vals in (result.get("ta_physical_ids") or {}).items():
        hint.append(f"{t}: {vals}")
    lines = []
    for i, r in enumerate(rows):
        rid, src, host, ts, obj, act, pr, pid, img, cmd, fp, sip, dip, dport, proto, g, pg = r
        cmd_s = (cmd or "").replace("\n", " ")[:120]
        lines.append(
            f"[{i}] id={rid} src={src} host={host} ts={ts} obj={obj}/{act} pr={pr} pid={pid} "
            f"img={img} cmd={cmd_s} file={fp} sip={sip} dip={dip}:{dport} {proto} "
            f"g={(g or '')[:8]} pg={(pg or '')[:8]}")
    prompt = (
        "以下是候选记录清单（编号从 0 开始）：\n" + "\n".join(lines) +
        "\n\n各分组此前给出的战术映射（仅供参考，可修正）：\n" + "\n".join(hint) +
        "\n\n请输出最终 JSON。"
    )
    try:
        msg = _f5c534ebf03(
            [{"role": "system", "content": _CONSOLIDATE_SYSTEM},
             {"role": "user", "content": prompt}],
            temperature=0.0, reasoning_effort=None, model=_f0819578bd2(_JUDGE_MODELS))
        content = msg.get("content") or ""
        m = re.search(r"\{[\s\S]*\}", content)
        if not m:
            return result
        obj = json.loads(m.group(0))
        # 只保留真实存在的 id
        raw_ids = obj.get("physical_id_set", []) if isinstance(obj, dict) else []
        keep = _f04394825d9(con, [x for x in raw_ids if isinstance(x, str) and x])
        ta_raw = obj.get("ta_physical_ids", {}) if isinstance(obj, dict) else {}
        ta: dict[str, list[str]] = {}
        for t, vals in ta_raw.items():
            if not isinstance(t, str) or not re.fullmatch(r"TA\d{4}", t):
                continue
            vlist = vals if isinstance(vals, list) else [vals]
            vlist = _f04394825d9(con, [v for v in vlist if isinstance(v, str) and v])[:3]
            if vlist:
                ta[t] = vlist
        consolidated = {"ta_physical_ids": ta, "physical_id_set": keep}
        _f9ad0f70bec(f"  [consolidate] ta={list(ta.keys())} ids={len(keep)}")
        return consolidated
    except Exception as e:
        _f9ad0f70bec(f"  [consolidate] 失败，保留合并结果: {e}")
        return result


def _f27b872c56e(name: str, con: Any, temperature: float = 0.1, focus_tactics: list[str] | None = None) -> dict[str, Any]:
    total = con.execute("SELECT count(*) FROM events").fetchone()[0]
    _f9ad0f70bec(f"=== scenario={name} total={total} ===")
    briefing, tactic_priority = brief._fdd1e7031b6(con)
    _f9ad0f70bec(f"  [brief] {len(briefing)} 字符 tactics={tactic_priority}")
    focus_note = ""
    if focus_tactics:
        focus_note = ("\n\n【本次分工】你只负责调查这些战术："
                      + "、".join(focus_tactics)
                      + "。其他战术无需调查，集中精力把分到的战术查深查全。")
    messages: list[dict] = [
        {"role": "system", "content": prompts.SYSTEM_PROMPT + "\n\n" + attck_kb._f2cd35ebf69()},
        {"role": "user", "content": prompts._fac5a3fad87(name, total) + focus_note + "\n\n" + briefing},
    ]
    start = time.time()
    last_prediction: dict[str, Any] | None = None
    explored_tactics: set[str] = set()

    max_turns = GROUP_TURNS if focus_tactics else MAX_TURNS
    for turn in range(max_turns):
        if time.time() - start > SCENARIO_TIMEOUT:
            break
        if turn < MAX_TURNS * EXPLORE_FRACTION:
            reasoning = REASONING_EXPLORE
            model = _f0819578bd2(_EXPLORE_MODELS)
        else:
            reasoning = REASONING_JUDGE
            model = _f0819578bd2(_JUDGE_MODELS)
        _f9ad0f70bec(f"\n=== turn {turn} reasoning={reasoning} model={model} ===")
        try:
            msg = _f6228f075df(messages, reasoning, model=model, temperature=temperature)
        except Exception as e:
            _f9ad0f70bec(f"  LLM 调用失败: {e}")
            messages.append({"role": "user", "content": f"（LLM 调用失败：{e}，请重试或直接 submit_answer）"})
            continue

        assistant = _f4b9feefe79(msg)
        messages.append(assistant)

        tool_calls = assistant.get("tool_calls") or []
        _f9ad0f70bec(f"  content: {(assistant.get('content') or '')[:200]!r}")
        for tc in tool_calls:
            _f9ad0f70bec(f"  tool_call: {tc['function']['name']} args={tc['function']['arguments'][:200]}")
        if not tool_calls:
            # 无工具调用：可能是模型在说明，提示它继续
            messages.append(
                {"role": "user", "content": "请继续：要么用 run_sql 查询，要么用 submit_answer 提交答案。"}
            )
            continue

        done = False
        for tc in tool_calls:
            fn = tc["function"]["name"]
            try:
                args = json.loads(tc["function"]["arguments"] or "{}")
            except json.JSONDecodeError:
                args = {}
            if not isinstance(args, dict):
                args = {}
            try:
                if fn == "run_sql":
                    sql = args.get("sql", "")
                    result = tools._f0c1d7b4cf5(con, sql)
                    _f9ad0f70bec(f"  run_sql: {sql[:200]}\n  -> {result[:600]}")
                    messages.append({"role": "tool", "tool_call_id": tc["id"], "content": result})
                elif fn == "lookup_attck":
                    q = str(args.get("query", "")).strip().upper()
                    if re.fullmatch(r"TA\d{4}", q):
                        explored_tactics.add(q)
                    result = attck_kb._f4bd8af2c99(args.get("query", ""))
                    _f9ad0f70bec(f"  lookup_attck: {args.get('query','')[:80]}\n  -> {result[:300]}")
                    messages.append({"role": "tool", "tool_call_id": tc["id"], "content": result})
                elif fn == "submit_answer":
                    ta = args.get("ta_physical_ids", {})
                    ids = args.get("physical_id_set", [])
                    _f9ad0f70bec(f"  submit_answer: ta={list(ta.keys()) if isinstance(ta, dict) else ta} ids={len(ids) if isinstance(ids, list) else ids}")
                    last_prediction = {"ta_physical_ids": ta, "physical_id_set": ids}
                    done = True
                else:
                    _f9ad0f70bec(f"  未知工具: {fn}")
                    messages.append({"role": "tool", "tool_call_id": tc["id"], "content": f"未知工具：{fn}"})
            except Exception as e:
                _f9ad0f70bec(f"  [tool-error] {fn}: {e}")
                messages.append(
                    {"role": "tool", "tool_call_id": tc["id"],
                     "content": f"工具执行出错：{e}。请检查 SQL/参数后重试，或换一种方式查询。"}
                )
        if done:
            break

        # 战术轮转：每 6 轮检查未覆盖的候选战术，强制换方向
        if turn > 0 and turn % 6 == 0 and tactic_priority:
            missing = [t for t in tactic_priority if t not in explored_tactics]
            if missing:
                _f9ad0f70bec(f"  [rotate] 未调查战术: {missing}")
                messages.append({"role": "user", "content":
                    "轮转提示：你还没调查这些战术 " + "、".join(missing[:4]) +
                    "。请用 lookup_attck 加载其中一个并定向查询相关日志，不要只盯当前方向。"})

        est = _fe48bc909c7(messages)
        if est > COMPACT_TOKENS * 0.8:
            _f9ad0f70bec(f"  [compact] 触发压缩 est={est} 阈值={int(COMPACT_TOKENS * 0.8)}")
            messages = _fe8ef3cbb40(messages)

        checkpoint_turn = max(10, max_turns - 6)
        if turn == checkpoint_turn and last_prediction is None:
            _f9ad0f70bec("  [checkpoint] 催促提交已确认发现")
            messages.append(
                {"role": "user", "content": "你已调查较长时间。请立即用 submit_answer 提交你目前已确认的攻击记录和战术：已确认的必须交出来，不要因为还有未查清的部分就交空，也不要继续无限补查。"}
            )

    # 收尾：若已 submit 则精化；否则发最后一次催促提交
    if last_prediction is None:
        try:
            seen_ids = _f5371538cf4(messages)
            seen_block = ""
            if seen_ids:
                seen_block = (
                    "\n\n【线索兜底】以下是你此前查询结果中出现过的记录 id 清单（可能混有正常记录，"
                    "需你按已核验的判断挑选恶意项；这些 id 都是真实存在的）：\n"
                    + "\n".join(seen_ids)
                )
            messages.append(
                {"role": "user", "content": "时间/轮数已到，请立即用 submit_answer 提交你最有把握的答案："
                 "把你已经确认的攻击记录和战术都交出来，不要交空（除非你确认整个场景确实没有任何攻击）。"
                 + seen_block}
            )
            msg = _f6228f075df(messages, REASONING_JUDGE, model=_f0819578bd2(_JUDGE_MODELS), temperature=temperature)
            assistant = _f4b9feefe79(msg)
            for tc in assistant.get("tool_calls") or []:
                if tc["function"]["name"] == "submit_answer":
                    try:
                        args = json.loads(tc["function"]["arguments"] or "{}")
                    except json.JSONDecodeError:
                        args = {}
                    last_prediction = {
                        "ta_physical_ids": args.get("ta_physical_ids", {}),
                        "physical_id_set": args.get("physical_id_set", []),
                    }
        except Exception:
            pass

    if last_prediction is None:
        last_prediction = {"ta_physical_ids": {}, "physical_id_set": []}
    result = _f17c70398ee(con, last_prediction)
    _f9ad0f70bec(f"  [final] ta={list(result['ta_physical_ids'].keys())} ids={len(result['physical_id_set'])}")
    return result


def _f2d63505c49(con, result: dict) -> dict:
    """预算富余时，对 physical_id_set 中不在 TA 锚点里的记录做二次精筛，删掉模型判定的误报。"""
    ta_ids: set[str] = set()
    for vals in result.get("ta_physical_ids", {}).values():
        for v in (vals if isinstance(vals, list) else [vals]):
            if isinstance(v, str) and v:
                ta_ids.add(v)
    candidates = [pid for pid in result.get("physical_id_set", []) if pid not in ta_ids]
    if not candidates:
        return result
    placeholders = ",".join(["?"] * len(candidates))
    rows = con.execute(
        f"SELECT id, source, host, object, action, image_path, command_line, file_path, dst_ip, dst_port FROM events WHERE id IN ({placeholders})",
        candidates).fetchall()
    lines = [f"[{i}] id={r[0]} src={r[1]} host={r[2]} obj={r[3]} act={r[4]} img={r[5]} cmd={(r[6] or '')[:80]} file={r[7]} dst={r[8]}:{r[9]}"
             for i, r in enumerate(rows)]
    if not lines:
        return result
    prompt = ("下面是关联分析自动扩展出来的记录，可能是攻击链证据，也可能是正常操作。"
              "请逐条判断，把明确不属于攻击的（正常运维/无关并发）标记出来。"
              "只输出 JSON，形如 remove:[编号列表]，不确定的不要删。\n\n" + "\n".join(lines))
    try:
        msg = _f5c534ebf03(
            [{"role": "system", "content": "你是日志威胁研判员，只删除明确非攻击的记录。"},
             {"role": "user", "content": prompt}],
            temperature=0.0, reasoning_effort=None, model=_f0819578bd2(_JUDGE_MODELS))
        content = msg.get("content") or ""
        import re as _re
        m = _re.search(r"\{[^{}]*\}", content, _re.DOTALL)
        if m:
            obj = json.loads(m.group(0))
            remove_idx = {int(x) for x in obj.get("remove", []) if isinstance(x, (int, str)) and str(x).isdigit()}
            remove_ids = {rows[i][0] for i in remove_idx if 0 <= i < len(rows)}
            if remove_ids:
                result = {**result, "physical_id_set": [pid for pid in result["physical_id_set"] if pid not in remove_ids]}
                _f9ad0f70bec(f"  [second-pass] 删除误报 {len(remove_ids)} 条")
    except Exception as e:
        _f9ad0f70bec(f"  [second-pass] 失败，保留原结果: {e}")
    return result


def _f0b07092ca0(name: str, index_path: Path, data_dir: Path) -> dict[str, Any]:
    """便捷入口：内存建索引 + 分析（用于单场景测试）。"""
    con = etl._fc26bc2b784(index_path, data_dir)
    try:
        return _f2e6a64ffef(name, con)
    finally:
        con.close()
