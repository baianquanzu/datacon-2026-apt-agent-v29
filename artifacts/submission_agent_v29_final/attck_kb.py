"""ATT&CK 战术知识库（KB）：按 TA 组织，skill 式按需加载。

每个 TA 一个 markdown 文件放在 ``kb/`` 目录，约定：
- 第 1 行：``# TA0005 防御规避/隐蔽``
- 紧跟一个 ``> ...`` 块引用作为一句话简介（用于索引）
- 正文：常见技术形态 / 日志特征 / 示例 SQL

:func:`build_index_block` 生成常驻 prompt 的 TA 索引；
:func:`lookup` 供 ``lookup_attck`` 工具按需加载详情。
"""

from __future__ import annotations

import re
from pathlib import Path

KB_DIR = Path(__file__).resolve().parent / "kb"

_TITLE_RE = re.compile(r"^#\s*(TA\d{4})\s*(.*)$")


def _fd80c915217(tactic: str) -> str | None:
    p = KB_DIR / f"{tactic}.md"
    if not p.is_file():
        return None
    return p.read_text(encoding="utf-8")


def _f5beae3582a(text: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(">"):
            return line.lstrip(">").strip()
    return ""


def _f8e60764f76() -> list[tuple[str, str, str]]:
    """返回 [(tactic, title, summary), ...]，按 TA 编号排序。"""
    out: list[tuple[str, str, str]] = []
    for p in sorted(KB_DIR.glob("TA*.md")):
        text = p.read_text(encoding="utf-8")
        lines = text.splitlines()
        if not lines:
            continue
        m = _TITLE_RE.match(lines[0].strip())
        if not m:
            continue
        out.append((m.group(1), m.group(2).strip(), _f5beae3582a(text)))
    out.sort(key=lambda x: x[0])
    return out


def _f2cd35ebf69() -> str:
    lines = ["# 战术知识库索引", "以下战术可用 lookup_attck(TAxxxx) 按需加载详情："]
    for tactic, title, summary in _f8e60764f76():
        line = f"- {tactic} {title}"
        if summary:
            line += f"：{summary}"
        lines.append(line)
    return "\n".join(lines)


def _f19863c8dbf() -> str:
    """拼接全部战术知识全文，注入 system prompt。

    低推理模型常不主动调用 lookup_attck，故将知识内联兜底，
    保证「TA → 日志特征 → 示例 SQL」始终可见。
    """
    parts = ["# ATT&CK 战术知识库（据此定向排查；稀有度/低频只是线索，不单独证明恶意）"]
    for tactic, _title, _summary in _f8e60764f76():
        text = _fd80c915217(tactic)
        if text:
            parts.append(text.strip())
    return "\n\n".join(parts)


def _f4bd8af2c99(query: str) -> str:
    q = (query or "").strip().upper()
    if re.fullmatch(r"TA\d{4}", q):
        text = _fd80c915217(q)
        if text:
            return text
        return f"未找到 {q} 的知识条目。可用索引：\n{_f2cd35ebf69()}"
    ql = q.lower()
    hits = [
        (tactic, title, summary)
        for tactic, title, summary in _f8e60764f76()
        if ql in tactic.lower() or ql in title.lower() or ql in summary.lower()
    ]
    if len(hits) == 1:
        return _fd80c915217(hits[0][0]) or ""
    if hits:
        names = "\n".join(f"- {t} {ti}：{s}" for t, ti, s in hits)
        return f"「{query}」匹配到多个战术，请指定具体 TA 编号：\n{names}"
    return f"未匹配到「{query}」。可用战术：\n{_f2cd35ebf69()}"
