"""ETL：把单个场景的异构日志解析进 DuckDB 索引。

按扩展名通用解析，产出单表 ``events`` + ``payload`` 自描述列，抗 B 榜未知日志类型。

解析契约（与 docs/Label_Index_字段说明.md 一致，按 filepath 后缀）：
- ``.json``     → JSONL，一行一条，第 N 行 = linenumber N
- ``.xml``      → 第 N 个 ``<Event>...</Event>`` 块
- ``.bash_history`` → 第 N 条 ``#<unix秒>`` + 命令正文的分组
- 其它（``.log`` 等）→ 第 N 行文本
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import sqlite3

# Zeek 常见日志类型；未知的 .json 一律归为 "json"（通用 JSONL，字段留在 payload）
ZEEK_NAMES = {
    "conn", "dns", "http", "ssl", "files", "x509", "ocsp", "dhcp", "smtp", "pe",
    "ntp", "sip", "snmp", "rdp", "tunnel", "weird", "known_hosts", "known_services",
}

_EVENT_RE = re.compile(r"<Event\b.*?</Event>", re.DOTALL)
_BASH_TS_RE = re.compile(r"^#\d+$")
_ISO_TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?"
    r"(Z|z|[+-]\d{2}:?\d{2})?$"
)

COLS = [
    "id", "filepath", "linenumber", "source", "host", "ts",
    "object", "action", "event_id", "principal", "pid", "ppid",
    "command_line", "image_path", "file_path",
    "src_ip", "src_port", "dst_ip", "dst_port", "proto",
    "query", "uri", "server_name", "payload",
    "guid", "pguid", "logon_id",
]

DDL = (
    "CREATE TABLE IF NOT EXISTS events ("
    "id VARCHAR, filepath VARCHAR, linenumber BIGINT, source VARCHAR, "
    "host VARCHAR, ts BIGINT, "
    "object VARCHAR, action VARCHAR, event_id BIGINT, principal VARCHAR, "
    "pid BIGINT, ppid BIGINT, "
    "command_line VARCHAR, image_path VARCHAR, file_path VARCHAR, "
    "src_ip VARCHAR, src_port BIGINT, dst_ip VARCHAR, dst_port BIGINT, proto VARCHAR, "
    "query VARCHAR, uri VARCHAR, server_name VARCHAR, payload VARCHAR, "
    "guid VARCHAR, pguid VARCHAR, logon_id VARCHAR"
    ")"
)

_EMPTY = {
    "host": None, "ts": None, "object": None, "action": None, "event_id": None,
    "principal": None, "pid": None, "ppid": None, "command_line": None,
    "image_path": None, "file_path": None, "src_ip": None, "src_port": None,
    "dst_ip": None, "dst_port": None, "proto": None, "query": None,
    "uri": None, "server_name": None, "payload": None,
    "guid": None, "pguid": None, "logon_id": None,
}


# --------------------------------------------------------------------------- #
# 分类与通用工具
# --------------------------------------------------------------------------- #
def _f34078816af(filepath: str) -> str:
    fn = filepath.replace("\\", "/")
    base = fn.rsplit("/", 1)[-1].lower()
    if base == "ecar.json":
        return "ecar"
    if base.endswith(".xml"):
        if "security" in base:
            return "security"
        if "sysmon" in base:
            return "sysmon"
        return "xml"
    if base.endswith(".json"):
        stem = base[:-5]
        return ("zeek_" + stem) if stem in ZEEK_NAMES else "json"
    if base.endswith(".bash_history"):
        return "bash"
    if "audit" in base:
        return "audit"
    if "syslog" in base:
        return "syslog"
    if "access" in base or "web" in base:
        return "web"
    return "text"


def _f0b8ed836cb(filepath: str) -> str | None:
    parts = filepath.replace("\\", "/").split("/")
    if parts and parts[0] == "data":
        parts = parts[1:]
    if not parts:
        return None
    hostdir = parts[0].split(".")[0]
    return hostdir or None


def _fba8d6ab0a6(x: Any) -> int | None:
    if x is None or isinstance(x, bool):
        return None
    if isinstance(x, int):
        return x
    s = str(x).strip()
    if not s:
        return None
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    except ValueError:
        return None


def _f65d66dbeac(x: Any) -> str | None:
    """归一化进程/实体 GUID：去花括号与空白，空值/全零视为无效。"""
    if x is None or isinstance(x, bool):
        return None
    s = str(x).strip().strip("{}")
    if not s:
        return None
    hexdigits = re.sub(r"[^0-9a-fA-F]", "", s)
    # 无任何十六进制字符，或全零 GUID（如 00000000-...）不能作为可靠连接键
    if not hexdigits or all(c == "0" for c in hexdigits):
        return None
    return s


def _f4d3b0bdae7(ts: Any) -> int | None:
    if ts is None or isinstance(ts, bool):
        return None
    if isinstance(ts, int):
        return ts  # eCAR 已是毫秒
    if isinstance(ts, float):
        return int(ts * 1000)  # Zeek 秒 → 毫秒
    if isinstance(ts, str):
        s = ts.strip().strip("[]")
        if not s:
            return None
        try:
            return int(float(s) * 1000)
        except ValueError:
            pass
        # 手工解析 ISO 时间戳，兼容 1~9 位小数秒（Windows XML 常见 7 位微秒精度）
        m = _ISO_TS_RE.match(s)
        if m:
            y, mo, d, h, mi, sec, frac, tz = m.groups()
            # 仅处理 UTC/无时区；带偏移的交给下方 strptime 的 %z 格式
            if tz is None or tz.lower() == "z":
                try:
                    dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(sec),
                                  tzinfo=timezone.utc)
                    base_ms = int(dt.timestamp() * 1000)
                    if frac:
                        base_ms += int((frac + "000000")[:3])  # 取前 3 位小数作毫秒
                    return base_ms
                except ValueError:
                    pass
        for fmt in (
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%dT%H:%M:%S%z",
            "%d/%b/%Y:%H:%M:%S %z",
        ):
            try:
                dt = datetime.strptime(s, fmt)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return int(dt.timestamp() * 1000)
            except ValueError:
                continue
    return None


# --------------------------------------------------------------------------- #
# 各来源字段抽取
# --------------------------------------------------------------------------- #
def _f0e534bcda9(record: dict[str, Any]) -> dict[str, Any]:
    props = record.get("properties") or {}
    return {
        "host": record.get("hostname"),
        "ts": _f4d3b0bdae7(record.get("timestamp_ms")),
        "object": record.get("object"),
        "action": record.get("action"),
        "event_id": None,
        "principal": record.get("principal"),
        "pid": _fba8d6ab0a6(record.get("pid")),
        "ppid": _fba8d6ab0a6(record.get("ppid")),
        "command_line": props.get("command_line"),
        "image_path": props.get("image_path"),
        "file_path": props.get("file_path"),
        "src_ip": props.get("src_ip"),
        "src_port": _fba8d6ab0a6(props.get("src_port")),
        "dst_ip": props.get("dst_ip"),
        "dst_port": _fba8d6ab0a6(props.get("dst_port")),
        "proto": props.get("protocol"),
        "query": None, "uri": None, "server_name": None,
        "payload": json.dumps(record, ensure_ascii=False),
        "guid": _f65d66dbeac(record.get("objectID")),
        "pguid": _f65d66dbeac(record.get("actorID")),
        "logon_id": props.get("logon_id"),
    }


def _f65c79e1b28(record: dict[str, Any]) -> dict[str, Any]:
    # Zeek 日志用扁平键：id.orig_h / id.orig_p / id.resp_h / id.resp_p
    # Zeek conn 自带 uid（连接级标识），放入 guid 便于关联 http/ssl/files
    return {
        "host": None,
        "ts": _f4d3b0bdae7(record.get("ts")),
        "object": None, "action": None, "event_id": None, "principal": None,
        "pid": None, "ppid": None, "command_line": None, "image_path": None,
        "file_path": None,
        "src_ip": record.get("id.orig_h"),
        "src_port": _fba8d6ab0a6(record.get("id.orig_p")),
        "dst_ip": record.get("id.resp_h"),
        "dst_port": _fba8d6ab0a6(record.get("id.resp_p")),
        "proto": record.get("proto"),
        "query": record.get("query"),
        "uri": record.get("uri"),
        "server_name": record.get("server_name"),
        "payload": json.dumps(record, ensure_ascii=False),
        "guid": _f65d66dbeac(record.get("uid")),
        "pguid": None, "logon_id": None,
    }


def _f3664dc86e3(record: dict[str, Any]) -> dict[str, Any]:
    """未知 .json 类型：尽力抽公共字段，其余全在 payload。"""
    ts = None
    for k in ("timestamp_ms", "timestamp", "ts", "time", "@timestamp", "event_time"):
        if k in record:
            ts = _f4d3b0bdae7(record[k])
            break
    host = None
    for k in ("hostname", "host", "computer", "Computer", "host_name"):
        if k in record:
            host = str(record[k]).split(".")[0]
            break
    return {
        "host": host, "ts": ts,
        "object": record.get("object"), "action": record.get("action"),
        "event_id": _fba8d6ab0a6(record.get("event_id") or record.get("EventID")),
        "principal": record.get("principal") or record.get("user") or record.get("User"),
        "pid": _fba8d6ab0a6(record.get("pid") or record.get("ProcessId")),
        "ppid": _fba8d6ab0a6(record.get("ppid") or record.get("ParentProcessId")),
        "command_line": record.get("command_line") or record.get("CommandLine"),
        "image_path": record.get("image_path") or record.get("Image"),
        "file_path": record.get("file_path") or record.get("TargetFilename"),
        "src_ip": record.get("src_ip"), "src_port": _fba8d6ab0a6(record.get("src_port")),
        "dst_ip": record.get("dst_ip"), "dst_port": _fba8d6ab0a6(record.get("dst_port")),
        "proto": record.get("proto") or record.get("protocol"),
        "query": record.get("query"), "uri": record.get("uri"),
        "server_name": record.get("server_name"),
        "payload": json.dumps(record, ensure_ascii=False),
        "guid": _f65d66dbeac(record.get("objectID") or record.get("ProcessGuid") or record.get("ProcessGUID") or record.get("uid")),
        "pguid": _f65d66dbeac(record.get("actorID") or record.get("ParentProcessGuid") or record.get("ParentProcessGUID")),
        "logon_id": record.get("logon_id") or record.get("LogonId") or record.get("TargetLogonId"),
    }


def _f902895dfe5(raw: str, is_sysmon: bool) -> dict[str, Any]:
    evid = re.search(r"<EventID[^>]*>([^<]*)</EventID>", raw)
    sys_time = re.search(r'SystemTime="([^"]+)"', raw)
    computer = re.search(r"<Computer>([^<]*)</Computer>", raw)
    data = dict(re.findall(r'<Data\s+Name="([^"]+)"[^>]*>(.*?)</Data>', raw, re.DOTALL))
    data = {k: v.strip() for k, v in data.items()}

    if is_sysmon:
        principal = (data.get("User") or "").split("\\")[-1] or None
        command_line = data.get("CommandLine")
        image_path = data.get("Image")
        file_path = data.get("TargetFilename") or data.get("ImageLoaded")
        pid = _fba8d6ab0a6(data.get("ProcessId"))
        ppid = _fba8d6ab0a6(data.get("ParentProcessId"))
        guid = _f65d66dbeac(data.get("ProcessGuid") or data.get("TargetProcessGUID") or data.get("SourceProcessGUID"))
        pguid = _f65d66dbeac(data.get("ParentProcessGuid") or data.get("SourceProcessGUID"))
        logon_id = None
    else:  # security
        principal = data.get("TargetUserName") or data.get("SubjectUserName")
        command_line = data.get("CommandLine")
        image_path = data.get("NewProcessName") or data.get("ProcessName")
        file_path = data.get("TargetFilename")
        pid = _fba8d6ab0a6(data.get("NewProcessId") or data.get("ProcessId"))
        ppid = None
        guid = None
        pguid = None
        logon_id = data.get("TargetLogonId") or data.get("SubjectLogonId")

    payload = {
        "event_id": evid.group(1) if evid else None,
        "computer": computer.group(1) if computer else None,
        "system_time": sys_time.group(1) if sys_time else None,
        **data,
    }
    return {
        "host": (computer.group(1) or "").split(".")[0] if computer else None,
        "ts": _f4d3b0bdae7(sys_time.group(1)) if sys_time else None,
        "object": None, "action": None,
        "event_id": _fba8d6ab0a6(evid.group(1)) if evid else None,
        "principal": principal, "pid": pid, "ppid": ppid,
        "command_line": command_line, "image_path": image_path, "file_path": file_path,
        "src_ip": None, "src_port": None, "dst_ip": None, "dst_port": None, "proto": None,
        "query": None, "uri": None, "server_name": None,
        "payload": json.dumps(payload, ensure_ascii=False),
        "guid": guid, "pguid": pguid, "logon_id": logon_id,
    }


def _fde04a42cdb(record: dict[str, Any], filepath: str) -> dict[str, Any]:
    command = record.get("command", "")
    username = Path(filepath).stem
    return {
        "host": _f0b8ed836cb(filepath),
        "ts": _f4d3b0bdae7(record.get("timestamp")),
        "object": None, "action": None, "event_id": None,
        "principal": username or None, "pid": None, "ppid": None,
        "command_line": command or None,
        "image_path": None, "file_path": None,
        "src_ip": None, "src_port": None, "dst_ip": None, "dst_port": None, "proto": None,
        "query": None, "uri": None, "server_name": None,
        "payload": json.dumps({"timestamp": record.get("timestamp"), "command": command},
                             ensure_ascii=False),
    }


def _fc8a2441a12(line: str) -> dict[str, Any]:
    """解析 Linux audit.log 一行：type=XXX msg=audit(ts:serial): key=val ..."""
    out = dict(_EMPTY)
    out["payload"] = json.dumps({"raw": line}, ensure_ascii=False)
    m = re.match(r"^type=([A-Z0-9_]+)\s+msg=audit\(([\d.]+):(\d+)\):\s*(.*)$", line)
    if not m:
        out["command_line"] = line
        return out
    typ, ts_s, serial, rest = m.groups()
    out["object"] = typ
    out["ts"] = _f4d3b0bdae7(float(ts_s))
    out["event_id"] = int(serial)

    def _f5ef2e82144(key: str) -> str | None:
        m2 = re.search(rf'\b{key}="([^"]*)"', rest) or re.search(rf"\b{key}=(\S+)", rest)
        return m2.group(1) if m2 else None

    out["image_path"] = _f5ef2e82144("exe")
    out["pid"] = _fba8d6ab0a6(_f5ef2e82144("pid"))
    out["ppid"] = _fba8d6ab0a6(_f5ef2e82144("ppid"))
    out["principal"] = _f5ef2e82144("auid") or _f5ef2e82144("uid")
    proctitle = _f5ef2e82144("proctitle")
    comm = _f5ef2e82144("comm")
    out["command_line"] = proctitle or comm or line
    return out


def _f0edd1c5362(line: str, filepath: str, source: str) -> dict[str, Any]:
    out = dict(_EMPTY)
    out["host"] = _f0b8ed836cb(filepath)
    out["payload"] = json.dumps({"raw": line}, ensure_ascii=False)
    if source == "syslog":
        m = re.match(r"^<(\d+)>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+-\s+-\s+(.*)$", line)
        if m:
            pri, ver, ts_s, host_s, app, pid_s, msg = m.groups()
            out["host"] = host_s.split(".")[0] or out["host"]
            out["ts"] = _f4d3b0bdae7(ts_s)
            out["command_line"] = msg or None
            out["payload"] = json.dumps(
                {"raw": line, "pri": pri, "program": app, "pid": pid_s,
                 "message": msg, "host": host_s}, ensure_ascii=False)
    elif source == "web":
        m = re.match(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d+) (\d+|-)', line)
        if m:
            client_ip, ts_s, request, status, size = m.groups()
            out["src_ip"] = client_ip or None
            out["ts"] = _f4d3b0bdae7(ts_s)
            out["command_line"] = request or None
            out["uri"] = request.split(" ")[1] if request else None
            out["payload"] = json.dumps(
                {"raw": line, "client_ip": client_ip, "request": request,
                 "status": status, "size": size}, ensure_ascii=False)
    else:  # text
        out["command_line"] = line or None
    return out


# --------------------------------------------------------------------------- #
# 读取与建表
# --------------------------------------------------------------------------- #
def _f421020acb1(data_dir: Path, filepath: str) -> Path:
    rel = Path(filepath.replace("\\", "/"))
    if rel.parts and rel.parts[0] == "data":
        rel = Path(*rel.parts[1:])
    return data_dir / rel


def _f6df188b88d(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    ts: int | None = None
    lines: list[str] = []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            if _BASH_TS_RE.fullmatch(line):
                if ts is not None:
                    records.append({"timestamp": ts, "command": "\n".join(lines)})
                ts = int(line[1:])
                lines = []
            elif ts is not None:
                lines.append(line)
    if ts is not None:
        records.append({"timestamp": ts, "command": "\n".join(lines)})
    if not records:  # 无时间戳标记时退化为每非空行一条
        records = [
            {"timestamp": None, "command": line}
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip()
        ]
    return records


def _fabfb08ceb5(
    data_dir: Path, filepath: str, wanted: set[int], source: str
) -> Iterator[tuple[int, Any]]:
    path = _f421020acb1(data_dir, filepath)
    if source == "ecar" or source == "json" or source.startswith("zeek_"):
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                if i in wanted:
                    try:
                        yield i, json.loads(line)
                    except json.JSONDecodeError:
                        yield i, {"raw_text": line.rstrip("\n")}
    elif source in ("security", "sysmon", "xml"):
        text = path.read_text(encoding="utf-8", errors="replace")
        for i, m in enumerate(_EVENT_RE.finditer(text), 1):
            if i in wanted:
                yield i, m.group(0)
    elif source == "bash":
        for i, rec in enumerate(_f6df188b88d(path), 1):
            if i in wanted:
                yield i, rec
    else:  # syslog / web / text
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                if i in wanted:
                    yield i, line.rstrip("\n")


def _fd9a400e217(pid: str, filepath: str, ln: int, source: str, content: Any) -> tuple:
    if source == "ecar":
        extra = _f0e534bcda9(content) if isinstance(content, dict) else _f0edd1c5362(str(content), filepath, "text")
    elif source.startswith("zeek_"):
        extra = _f65c79e1b28(content) if isinstance(content, dict) else _f0edd1c5362(str(content), filepath, "text")
    elif source == "json":
        extra = _f3664dc86e3(content) if isinstance(content, dict) else _f0edd1c5362(str(content), filepath, "text")
    elif source in ("security", "sysmon", "xml"):
        extra = _f902895dfe5(str(content), is_sysmon=(source == "sysmon"))
    elif source == "bash":
        extra = _fde04a42cdb(content, filepath)
    elif source == "audit":
        extra = _fc8a2441a12(str(content))
    else:  # syslog / web / text
        extra = _f0edd1c5362(str(content), filepath, source)
    if extra.get("host") is None:
        # 各 source 抽取后仍无 host 的（如 zeek 网络日志无逐条 hostname），
        # 回退用目录名作为采集器 host，保证 host 列不出现 NULL。
        extra["host"] = _f0b8ed836cb(filepath)
    base = {"id": pid, "filepath": filepath, "linenumber": ln, "source": source}
    base.update(extra)
    return tuple(base.get(c) for c in COLS)


def _fc26bc2b784(index_path: Path, data_dir: Path, con: sqlite3.Connection | None = None) -> sqlite3.Connection:
    """把 Label_Index.json + data/ 灌进 DuckDB，返回连接（内存库）。"""
    index = json.loads(Path(index_path).read_text(encoding="utf-8"))
    by_file: dict[str, list[tuple[int, str]]] = {}
    for pid, entry in index.items():
        fp = entry.get("filepath")
        ln = entry.get("linenumber")
        if isinstance(fp, str) and fp.strip() and isinstance(ln, int) and ln >= 1:
            by_file.setdefault(fp, []).append((ln, pid))

    con = con or sqlite3.connect(":memory:")
    con.execute(DDL)
    rows: list[tuple] = []
    placeholders = ",".join(["?"] * len(COLS))

    def _f2872daeb27() -> None:
        if rows:
            con.executemany(f"INSERT INTO events VALUES ({placeholders})", rows)
            rows.clear()

    for fp, items in by_file.items():
        wanted = {ln: pid for ln, pid in items}
        source = _f34078816af(fp)
        for ln, content in _fabfb08ceb5(data_dir, fp, set(wanted), source):
            rows.append(_fd9a400e217(wanted[ln], fp, ln, source, content))
            if len(rows) >= 50000:
                _f2872daeb27()
    _f2872daeb27()
    con.commit()
    return con
