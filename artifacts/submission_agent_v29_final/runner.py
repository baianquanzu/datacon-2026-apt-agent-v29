"""参赛智能体入口：遍历场景，并发调用 Agent 分析，写出 predict.json + done.txt。

入口：``python -m submission_agent.runner``（Dockerfile 的 ENTRYPOINT）。
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import sqlite3

from . import agent, etl
from .tools import _f54114d354c

CONCURRENCY = 4  # Q3：场景并发路数

ANSWER_PATH = os.environ.get("ANSWER_PATH", "").strip()
DATA_PATH = os.environ.get("DATA_PATH", "").strip()


def _fdb35473d8a(data_root: Path) -> list[tuple[str, Path, Path]]:
    scenarios: list[tuple[str, Path, Path]] = []
    for index_path in sorted(data_root.glob("*/Label_Index.json")):
        if not index_path.is_file():
            continue
        data_dir = index_path.parent / "data"
        if data_dir.is_dir():
            scenarios.append((index_path.parent.name, index_path, data_dir))
    return scenarios


def _f2176ad6ba1(path: Path, prediction: dict[str, Any]) -> None:
    rendered = json.dumps(prediction, ensure_ascii=False, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(rendered, encoding="utf-8")
    temporary.replace(path)


def _fcaff79aef8(name: str, db_path: Path) -> dict[str, Any]:
    con = sqlite3.connect(str(db_path))
    try:
        prediction = agent._f2e6a64ffef(name, con)
        _f54114d354c(prediction)
        return prediction
    finally:
        con.close()


def _f3aaee91f1c(answer_root: Path, scenarios: list[tuple[str, Path, Path]]) -> int:
    answer_root.mkdir(parents=True, exist_ok=True)
    failures = 0
    tmpdir = Path(tempfile.mkdtemp(prefix="aptm_idx_"))
    db_paths: dict[str, Path] = {}
    try:
        # Phase 1：顺序建索引到临时文件（ETL 是 CPU/内存密集，顺序做避免 GIL/IO 争抢）
        for name, index_path, data_dir in scenarios:
            db_path = tmpdir / f"{name}.sqlite"
            con = sqlite3.connect(str(db_path))
            try:
                etl._fc26bc2b784(index_path, data_dir, con)
            finally:
                con.close()
            db_paths[name] = db_path
            print(f"[runner] ETL 完成: {name}", file=sys.stderr)

        # Phase 2：并发跑 Agent（重叠 LLM 网络延迟）
        with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
            futures = {
                pool.submit(_fcaff79aef8, name, db_paths[name]): name
                for name, _i, _d in scenarios
            }
            for fut in as_completed(futures):
                name = futures[fut]
                target_dir = answer_root / name
                try:
                    prediction = fut.result()
                    _f2176ad6ba1(target_dir / "predict.json", prediction)
                    print(f"[runner] scenario={name} 完成", file=sys.stderr)
                except Exception:
                    failures += 1
                    print(f"场景 {name}\n{traceback.format_exc()}", file=sys.stderr)
                    try:
                        target_dir.mkdir(parents=True, exist_ok=True)
                        _f2176ad6ba1(
                            target_dir / "predict.json",
                            {"ta_physical_ids": {}, "physical_id_set": []},
                        )
                    except Exception:
                        pass
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    (answer_root / "done.txt").write_text("", encoding="utf-8")
    return 1 if failures else 0


def _f0b066166e2(answer_root: Path) -> None:
    answer_root.mkdir(parents=True, exist_ok=True)
    (answer_root / "done.txt").write_text("", encoding="utf-8")


def _fedf4ab11b1() -> int:
    if not ANSWER_PATH:
        print("[runner] ANSWER_PATH 未设置", file=sys.stderr)
        return 1
    answer_root = Path(ANSWER_PATH)
    if not DATA_PATH:
        print("[runner] DATA_PATH 未设置", file=sys.stderr)
        _f0b066166e2(answer_root)
        return 1
    data_root = Path(DATA_PATH)
    try:
        if not data_root.is_dir():
            print(f"[runner] DATA_PATH 不是目录: {data_root}", file=sys.stderr)
            _f0b066166e2(answer_root)
            return 1
        scenarios = _fdb35473d8a(data_root)
        if not scenarios:
            print(f"[runner] 未在 DATA_PATH 下发现场景: {data_root}", file=sys.stderr)
            _f0b066166e2(answer_root)
            return 1
        print(f"[runner] data_root={data_root} scenarios={len(scenarios)}", file=sys.stderr)
        return _f3aaee91f1c(answer_root, scenarios)
    except Exception:
        print(
            f"ANSWER_PATH={ANSWER_PATH!r}",
            f"DATA_PATH={DATA_PATH!r}",
            traceback.format_exc(),
            sep=chr(10),
            file=sys.stderr,
        )
        try:
            _f0b066166e2(answer_root)
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(_fedf4ab11b1())
