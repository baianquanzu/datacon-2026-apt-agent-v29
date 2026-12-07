"""Agent 工具层：run_sql（查 DuckDB）+ 预测校验。"""

from __future__ import annotations

import json
import re
from typing import Any

MAX_RESULT_ROWS = 100   # Q4：单次查询最多返回行数
MAX_CELL_CHARS = 300    # 单元格截断，防 token 爆炸

TACTIC_RE = re.compile(r"^TA\d{4}$")

_FORBIDDEN = {
    "INSERT", "UPDATE", "DELETE", "DROP", "CREATE", "ALTER", "COPY",
    "SET", "ATTACH", "DETACH", "PRAGMA", "EXPORT", "IMPORT", "TRUNCATE",
}

# 禁止访问文件系统的表函数（read_*/glob 等），防止绕过 events 表直接读文件（含答案 Label.json）
_FS_FUNC_RE = re.compile(
    r"\b(?:read_\w+|glob|parquet_scan|csv_scan|iceberg_scan|delta_scan)\s*\(", re.IGNORECASE
)


def _f0c1d7b4cf5(con: Any, sql: str) -> str:
    """执行只读 SQL，返回渲染后的文本（列头 + 截断行 + 总行数提示）。"""
    sql = (sql or "").strip().rstrip(";").strip()
    if not sql:
        return "空查询"
    first = sql.split(None, 1)[0].upper() if sql else ""
    if first in _FORBIDDEN:
        return f"禁止的操作：{first}（只允许 SELECT/WITH 等只读查询）"
    if _FS_FUNC_RE.search(sql):
        return "禁止的操作：不得通过 read_*/glob 等函数直接访问文件系统，只能查询 events 表"
    try:
        rel = con.execute(sql)
        cols = [d[0] for d in (rel.description or [])]
        rows = rel.fetchmany(MAX_RESULT_ROWS + 1)
    except Exception as e:
        return f"SQL 错误：{e}"
    truncated = len(rows) > MAX_RESULT_ROWS
    rows = rows[:MAX_RESULT_ROWS]
    total = None
    try:
        total = con.execute(f"SELECT count(*) FROM ({sql})").fetchone()[0]
    except Exception:
        total = None
    try:
        return _fb8ca958dc4(cols, rows, total, truncated)
    except Exception as e:
        return f"渲染错误：{e}（请改用 json_extract 或 CAST 提取文本列）"


def _f54c2a8c005(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, str):
        s = v
    else:
        try:
            s = json.dumps(v, ensure_ascii=False)
        except (TypeError, ValueError):
            # datetime/Decimal/UUID 等不可 JSON 序列化的值（如 to_timestamp 的结果）回退到 str
            s = str(v)
    s = s.replace("\n", "\\n").replace("\t", "\\t")
    if len(s) > MAX_CELL_CHARS:
        s = s[:MAX_CELL_CHARS] + f"…({len(s)}字符)"
    return s


def _fb8ca958dc4(cols: list[str], rows: list[tuple], total: int | None, truncated: bool) -> str:
    head: list[str] = []
    if total is not None:
        head.append(f"共 {total} 行")
    if truncated:
        head.append(f"仅显示前 {MAX_RESULT_ROWS} 行，请用 WHERE/GROUP BY/LIMIT 收窄")
    out: list[str] = []
    if head:
        out.append("；".join(head))
    if cols:
        out.append(" | ".join(cols))
    for r in rows:
        out.append(" | ".join(_f54c2a8c005(x) for x in r))
    return "\n".join(out)


def _f54114d354c(prediction: dict[str, Any]) -> None:
    """校验 predict.json 结构（与评分器要求一致）。"""
    if set(prediction) != {"ta_physical_ids", "physical_id_set"}:
        raise ValueError("predict.json 顶层必须且只能有 ta_physical_ids、physical_id_set")
    tactics = prediction["ta_physical_ids"]
    physical_ids = prediction["physical_id_set"]
    if not isinstance(tactics, dict) or not isinstance(physical_ids, list):
        raise ValueError("predict.json 字段类型错误")
    for tactic, raw_ids in tactics.items():
        if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic):
            raise ValueError(f"非法 ATT&CK tactic ID: {tactic!r}")
        values = raw_ids if isinstance(raw_ids, list) else [raw_ids]
        if not values or any(not isinstance(v, str) or not v for v in values):
            raise ValueError(f"{tactic} 的证据 ID 无效")
    if any(not isinstance(v, str) or not v for v in physical_ids):
        raise ValueError("physical_id_set 必须只包含非空字符串")
