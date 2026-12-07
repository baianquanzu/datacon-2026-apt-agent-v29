"""预扫描简报：Agent 自由探索前，用确定性 SQL 跑一遍通用高信号查询，
把命中的可疑候选线索注入 user 消息，兜住探索的随机性。

设计原则：
- 只查 ETL 归一化后的公共列（command_line / image_path / file_path / dst_ip /
  src_ip / host / principal / event_id / object / action），不碰 source 特有的
  payload 路径，B 榜换了日志来源照样适用。
- 按「模式」而非具体值匹配（非常规路径、非 System32 的 DLL、CN=IP 自签名证书、
  敏感目录写入、非内网出站、可疑命令关键词），不是背 A1/A2/A3 的答案。
- 每条查询独立 try/except，某类来源不存在时返回空，不影响其它。
- 产出的是候选线索，需 Agent 用 run_sql 回读 id/payload 逐条核验后再决定是否收录。
"""

from __future__ import annotations

from typing import Any

MAX_ROWS = 12
MAX_CELL = 100


def _f9c20f770be(v: Any) -> str:
    if v is None:
        return ""
    s = str(v).replace("\n", " ").replace("\t", " ")
    if len(s) > MAX_CELL:
        s = s[:MAX_CELL] + "…"
    return s


# (标题, SQL)
_QUERIES: list[tuple[str, str]] = [
    (
        "稀有/不常见进程执行（攻击常以不常见进程或命令启动）",
        """
        SELECT host, principal, image_path, substr(command_line, 1, 80) cl, COUNT(*) c
        FROM events
        WHERE ((source = 'ecar' AND object = 'PROCESS' AND action = 'CREATE')
               OR (source = 'sysmon' AND event_id = 1)
               OR (source = 'security' AND event_id = 4688))
          AND image_path IS NOT NULL
          AND lower(image_path) NOT LIKE '%setup%'
          AND lower(image_path) NOT LIKE '%install%'
          AND lower(image_path) NOT LIKE '%update%'
        GROUP BY 1, 2, 3, 4 ORDER BY c ASC LIMIT 15
        """,
    ),
    (
        "自定义/非常规路径的可执行文件",
        """
        SELECT host, principal, image_path, substr(command_line, 1, 80) cl, COUNT(*) c
        FROM events
        WHERE image_path IS NOT NULL
          AND (image_path LIKE '/usr/local/bin/%' OR image_path LIKE '/tmp/%'
               OR image_path LIKE '%temp%' OR image_path LIKE '%programdata%'
               OR image_path LIKE '%appdata%' OR image_path LIKE '%adfs%')
          AND lower(image_path) NOT LIKE '%setup%'
          AND lower(image_path) NOT LIKE '%install%'
          AND lower(image_path) NOT LIKE '%update%'
        GROUP BY 1,2,3,4 ORDER BY c ASC LIMIT 12
        """,
    ),
    (
        "DLL 侧加载/劫持（先被写入、后被加载的非 System32 DLL）",
        """
        SELECT host, image_path, file_path, COUNT(*) c
        FROM events
        WHERE lower(file_path) LIKE '%.dll'
          AND lower(file_path) NOT LIKE '%system32%'
          AND lower(file_path) NOT LIKE '%assembly%'
          AND file_path IN (
              SELECT file_path FROM events
              WHERE (object = 'FILE' AND action IN ('WRITE', 'CREATE')) OR event_id = 11
          )
        GROUP BY 1, 2, 3 ORDER BY c DESC LIMIT 15
        """,
    ),
    (
        "文件投放命令（copy/xcopy 到系统或敏感目录）",
        """
        SELECT id, host, principal, substr(command_line, 1, 120) cl
        FROM events
        WHERE command_line LIKE '%copy /y%' OR command_line LIKE '%xcopy%'
           OR command_line LIKE '%copy-item%' OR command_line LIKE '% cp %'
        ORDER BY ts LIMIT 15
        """,
    ),
    (
        "自签名且 CN 为 IP 的证书（直连 C2 候选）",
        """
        SELECT id, host, ts,
               json_extract(payload, '$."certificate.subject"') subj,
               json_extract(payload, '$."certificate.issuer"') iss
        FROM events
        WHERE source = 'zeek_x509'
          AND json_extract(payload, '$."certificate.subject"') LIKE 'CN=%'
          AND json_extract(payload, '$."certificate.subject"') = json_extract(payload, '$."certificate.issuer"')
        LIMIT 12
        """,
    ),
    (
        "敏感目录文件写入/投放",
        """
        SELECT host, principal, file_path, action, COUNT(*) c
        FROM events
        WHERE file_path IS NOT NULL
          AND (file_path LIKE '%adfs%' OR file_path LIKE '%programdata%'
               OR file_path LIKE '%/etc/%' OR file_path LIKE '%/usr/local/%'
               OR file_path LIKE '%startup%' OR file_path LIKE '%authorized_keys%'
               OR file_path LIKE '%.bashrc%')
        GROUP BY 1,2,3,4 ORDER BY c ASC LIMIT 12
        """,
    ),
    (
        "出站到非内网地址的连接",
        """
        SELECT host, src_ip, dst_ip, dst_port, proto, COUNT(*) c
        FROM events
        WHERE dst_ip IS NOT NULL
          AND dst_ip NOT LIKE '10.%' AND dst_ip NOT LIKE '192.168.%' AND dst_ip NOT LIKE '172.%'
          AND dst_ip NOT LIKE '127.%' AND dst_ip <> '0.0.0.0' AND dst_ip <> '255.255.255.255'
        GROUP BY 1,2,3,4,5 ORDER BY c DESC LIMIT 12
        """,
    ),
    (
        "可疑命令关键词",
        """
        SELECT id, host, principal, substr(command_line, 1, 100) cl
        FROM events
        WHERE command_line LIKE '%mimikatz%' OR command_line LIKE '%procdump%'
           OR command_line LIKE '%lsass%' OR command_line LIKE '%certutil%'
           OR command_line LIKE '%bitsadmin%' OR command_line LIKE '%DownloadString%'
           OR command_line LIKE '%IEX%' OR command_line LIKE '% -enc %'
           OR command_line LIKE '%| bash%' OR command_line LIKE '%/dev/tcp%'
           OR command_line LIKE '%copy /y%' OR command_line LIKE '%schtasks%'
           OR command_line LIKE '%regsvr32%' OR command_line LIKE '%rundll32%'
           OR command_line LIKE '%mshta%' OR command_line LIKE '%wmic%'
           OR command_line LIKE '% -w hidden%'
        ORDER BY ts LIMIT 30
        """,
    ),
    (
        "带来源 IP 的登录/认证事件",
        """
        SELECT host, principal, src_ip, COUNT(*) c
        FROM events
        WHERE src_ip IS NOT NULL AND src_ip <> '' AND src_ip <> '-'
          AND (event_id IN (4624, 4625, 4648, 4771, 4776) OR object = 'USER_SESSION')
        GROUP BY 1,2,3 ORDER BY c DESC LIMIT 12
        """,
    ),
    (
        "可疑目录进程启动的子进程链（父子 pid 关联）",
        """
        SELECT a.host, a.principal, a.image_path parent_proc, b.image_path child_proc, substr(b.command_line, 1, 80) child_cmd
        FROM events a JOIN events b
          ON a.source=b.source AND a.host=b.host AND a.pid=b.ppid
        WHERE a.image_path IS NOT NULL AND b.image_path IS NOT NULL
          AND (lower(a.image_path) LIKE '%downloads%' OR lower(a.image_path) LIKE '%temp%'
               OR lower(a.image_path) LIKE '%programdata%' OR lower(a.image_path) LIKE '%/tmp%'
               OR lower(a.image_path) LIKE '%/usr/local/%')
        LIMIT 20
        """,
    ),
    (
        "可疑进程派生子进程（GUID 父子链，替代 pid 关联）",
        """
        SELECT a.host, a.image_path parent_proc, b.image_path child_proc, substr(b.command_line, 1, 80) child_cmd
        FROM events a JOIN events b
          ON a.host=b.host AND a.guid=b.pguid
        WHERE a.object='PROCESS' AND a.action='CREATE'
          AND b.object='PROCESS' AND b.action='CREATE'
          AND (lower(a.image_path) LIKE '%downloads%' OR lower(a.image_path) LIKE '%temp%'
               OR lower(a.image_path) LIKE '%/tmp%' OR lower(a.image_path) LIKE '%/usr/local/%'
               OR lower(a.image_path) LIKE '%powershell%' OR lower(a.image_path) LIKE '%cmd%'
               OR lower(a.image_path) LIKE '%wscript%' OR lower(a.image_path) LIKE '%mshta%')
        LIMIT 20
        """,
    ),
    (
        "登录会话派生进程及其外联（账户→进程→IP 链）",
        """
        SELECT l.host, l.principal, p.image_path, substr(p.command_line,1,60) cmd, f.dst_ip, f.dst_port
        FROM events l
        JOIN events p ON l.host=p.host AND l.logon_id=p.logon_id
        JOIN events f ON p.host=f.host AND p.pid=f.pid AND p.image_path=f.image_path
        WHERE l.object='USER_SESSION' AND l.action='LOGIN'
          AND p.object='PROCESS' AND p.action='CREATE'
          AND f.object='FLOW' AND f.action='CONNECT'
          AND f.dst_ip NOT LIKE '10.%' AND f.dst_ip NOT LIKE '192.168.%'
          AND f.dst_ip NOT LIKE '172.%' AND f.dst_ip <> '127.0.0.1'
          AND (lower(p.image_path) LIKE '%powershell%' OR lower(p.image_path) LIKE '%cmd%'
               OR lower(p.image_path) LIKE '%bash%' OR lower(p.image_path) LIKE '%/usr/local/%'
               OR lower(p.image_path) LIKE '%/tmp%' OR lower(p.image_path) LIKE '%temp%')
        LIMIT 20
        """,
    ),
    (
        "可疑进程的完整行为链（同 host+pid 的进程/网络/文件）",
        """
        SELECT host, pid, source, object, action, substr(command_line, 1, 60) cmd, image_path, file_path, dst_ip, dst_port
        FROM events
        WHERE pid IN (
            SELECT DISTINCT pid FROM events
            WHERE image_path IS NOT NULL
              AND (lower(image_path) LIKE '%downloads%' OR lower(image_path) LIKE '%temp%'
                   OR lower(image_path) LIKE '%/tmp%')
        )
        ORDER BY host, pid, ts
        LIMIT 40
        """,
    ),
    (
        "进程级出站连接（可回溯发起进程）",
        """
        SELECT host, pid, image_path, dst_ip, dst_port, proto, COUNT(*) c
        FROM events
        WHERE dst_ip IS NOT NULL AND pid IS NOT NULL
          AND dst_ip NOT LIKE '10.%' AND dst_ip NOT LIKE '192.168.%'
          AND dst_ip NOT LIKE '172.%' AND dst_ip NOT LIKE '127.%'
          AND dst_ip <> '0.0.0.0'
        GROUP BY 1,2,3,4,5,6 ORDER BY c DESC LIMIT 20
        """,
    ),
    (
        "持久化相关（注册表 Run / 计划任务 / 服务 / 启动项）",
        """
        SELECT id, host, principal, substr(command_line,1,100) cl
        FROM events
        WHERE command_line LIKE '%CurrentVersion%Run%' OR command_line LIKE '%schtasks%'
           OR command_line LIKE '%sc create%' OR command_line LIKE '%startup%'
           OR command_line LIKE '%StartupApproved%' OR command_line LIKE '%autorun%'
        LIMIT 15
        """,
    ),
    (
        "提权相关（runas / 权限枚举 / UAC bypass）",
        """
        SELECT id, host, principal, substr(command_line,1,100) cl
        FROM events
        WHERE command_line LIKE '%runas%' OR command_line LIKE '%whoami /priv%'
           OR command_line LIKE '%token%' OR command_line LIKE '%bypass%'
           OR command_line LIKE '% SeDebugPrivilege%'
        LIMIT 15
        """,
    ),
    (
        "发现/枚举相关（账号、系统、网络、域）",
        """
        SELECT id, host, principal, substr(command_line,1,100) cl
        FROM events
        WHERE command_line LIKE '%whoami%' OR command_line LIKE '%net view%'
           OR command_line LIKE '%systeminfo%' OR command_line LIKE '%netstat%'
           OR command_line LIKE '%nltest%' OR command_line LIKE '%dsquery%'
           OR command_line LIKE '%ipconfig /all%' OR command_line LIKE '%tasklist%'
        LIMIT 15
        """,
    ),
    (
        "收集/打包相关（数据归档、配置导出）",
        """
        SELECT id, host, principal, substr(command_line,1,100) cl
        FROM events
        WHERE command_line LIKE '%makecab%' OR command_line LIKE '% 7z %'
           OR command_line LIKE '%zip%' OR command_line LIKE '%tar -%'
           OR command_line LIKE '%export%' OR command_line LIKE '%dump%'
        LIMIT 15
        """,
    ),
    (
        "渗出/大量外发相关（大流量、上传工具）",
        """
        SELECT host, pid, image_path, dst_ip, dst_port, proto, COUNT(*) c
        FROM events
        WHERE dst_ip IS NOT NULL AND dst_ip NOT LIKE '10.%' AND dst_ip NOT LIKE '192.168.%'
          AND dst_ip NOT LIKE '172.%' AND dst_ip NOT LIKE '127.%'
          AND (command_line LIKE '%upload%' OR command_line LIKE '%curl%'
               OR command_line LIKE '%wget%' OR proto IN ('tcp','udp'))
        GROUP BY 1,2,3,4,5,6 ORDER BY c DESC LIMIT 15
        """,
    ),
    (
        "资源开发/Linux 工具相关（非常规路径工具、配置检查）",
        """
        SELECT id, host, principal, substr(command_line,1,100) cl
        FROM events
        WHERE command_line LIKE '%/usr/local/%' OR command_line LIKE '%/opt/%'
           OR command_line LIKE '%/tmp/%' OR command_line LIKE '%config%'
           OR command_line LIKE '%show%' OR command_line LIKE '%list%'
        LIMIT 15
        """,
    ),
]


_TACTIC_MAP = {
    "稀有/不常见进程执行（攻击常以不常见进程或命令启动）": ["TA0002"],
    "自定义/非常规路径的可执行文件": ["TA0002", "TA0005"],
    "DLL 侧加载/劫持（先被写入、后被加载的非 System32 DLL）": ["TA0005"],
    "文件投放命令（copy/xcopy 到系统或敏感目录）": ["TA0002"],
    "自签名且 CN 为 IP 的证书（直连 C2 候选）": ["TA0011"],
    "敏感目录文件写入/投放": ["TA0003", "TA0005"],
    "出站到非内网地址的连接": ["TA0011"],
    "可疑命令关键词": ["TA0002"],
    "带来源 IP 的登录/认证事件": ["TA0008", "TA0001"],
    "可疑目录进程启动的子进程链（父子 pid 关联）": ["TA0002", "TA0008"],
    "可疑进程派生子进程（GUID 父子链，替代 pid 关联）": ["TA0002", "TA0005"],
    "登录会话派生进程及其外联（账户→进程→IP 链）": ["TA0001", "TA0002", "TA0011"],
    "可疑进程的完整行为链（同 host+pid 的进程/网络/文件）": ["TA0002"],
    "进程级出站连接（可回溯发起进程）": ["TA0011"],
    "持久化相关（注册表 Run / 计划任务 / 服务 / 启动项）": ["TA0003"],
    "提权相关（runas / 权限枚举 / UAC bypass）": ["TA0004"],
    "发现/枚举相关（账号、系统、网络、域）": ["TA0007"],
    "收集/打包相关（数据归档、配置导出）": ["TA0009"],
    "渗出/大量外发相关（大流量、上传工具）": ["TA0010"],
    "资源开发/Linux 工具相关（非常规路径工具、配置检查）": ["TA0112"],
}


def _fdd1e7031b6(con: Any):
    """在已建好的数据库连接上运行预扫描，返回 (候选线索文本, 命中战术优先级)。"""
    parts: list[str] = [
        "# 预扫描候选线索（代码确定性生成，仅供核验参考，勿直接当作攻击）",
        "以下按通用模式匹配，命中不代表攻击；需用 run_sql 回读 id/payload，结合四要素与反臆造原则逐条确认后再决定是否收录。",
    ]
    # 环境主机清单（hostname 只作角色提示，可能是采集器或诱饵，勿据此定论）
    try:
        hosts = con.execute(
            "SELECT host, COUNT(*) c FROM events WHERE host IS NOT NULL AND host <> '' "
            "GROUP BY 1 ORDER BY c DESC LIMIT 30"
        ).fetchall()
        if hosts:
            lines = ["\n## 环境主机（hostname 暗示角色，仅作参考）"]
            lines.append("host | c")
            for r in hosts:
                lines.append(f"{r[0]} | {r[1]}")
            lines.append(
                "角色惯例：DC=域控、WEB=Web/身份、APP=应用、DB=数据库、MAIL=邮件、"
                "FS=文件、WKS=工作站、SENSOR/NET=采集器（非真实主机）。优先排查身份/Web/应用主机。"
            )
            parts.append("\n".join(lines))
    except Exception as e:
        parts.append(f"\n## 环境主机\n（查询失败：{e}）")
    hit_tactics: list[str] = []
    for title, sql in _QUERIES:
        try:
            rel = con.execute(sql)
            cols = [d[0] for d in (rel.description or [])]
            rows = rel.fetchmany(MAX_ROWS + 1)
            if not rows:
                parts.append(f"\n## {title}\n（无命中）")
                continue
            for t in _TACTIC_MAP.get(title, []):
                if t not in hit_tactics:
                    hit_tactics.append(t)
            truncated = len(rows) > MAX_ROWS
            rows = rows[:MAX_ROWS]
            lines = [f"\n## {title}"]
            if truncated:
                lines.append(f"（仅显示前 {MAX_ROWS} 条）")
            lines.append(" | ".join(cols))
            for r in rows:
                lines.append(" | ".join(_f9c20f770be(x) for x in r))
            parts.append("\n".join(lines))
        except Exception as e:
            parts.append(f"\n## {title}\n（查询失败：{e}）")
    if hit_tactics:
        parts.insert(1, "## 场景战术优先级\n该场景线索涉及的战术（按线索强度排序）：" + "、".join(hit_tactics) +
                     "\n请优先调查，并轮流覆盖这些战术，不要只盯第一个方向。")
    return "\n".join(parts), hit_tactics
