# The worker pool: a memory limit per worker and a worker replaced after it dies.

import multiprocessing
import sys
from pathlib import Path

import pytest

from conftest import PE64
from eous import pool, report


def hoard(path: Path) -> report.Analysis:
    try:
        bytearray(1 << 30)
    except MemoryError:
        return report.Analysis(path, None, None, report.Refusal(report.UNREADABLE, "held"))
    return report.Analysis(path, None, None, None)


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS enforces no memory limit")
def test_a_worker_cannot_allocate_past_its_memory_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pool, "MEMORY_BASE", 64 << 20)
    [result] = pool.analyse([PE64], hoard)
    assert result.refusal is not None
    assert result.refusal.detail == "held"


@pytest.mark.skipif(
    sys.platform == "win32", reason="Windows accepts the write and the file reads as crashed"
)
def test_a_worker_that_died_while_idle_is_replaced_before_its_next_file() -> None:
    worker = pool._start(report.analyse)
    worker.process.kill()
    worker.process.join()
    replaced = pool._assign(worker, report.analyse, iter([0]), [PE64], [PE64.stat().st_size])
    try:
        assert replaced is not worker
        assert replaced.connection.recv().digest is not None
    finally:
        replaced.connection.send(None)
        replaced.process.join()


def explode(path: Path) -> report.Analysis:
    raise RuntimeError("boom")


def test_an_exception_in_a_worker_refuses_that_file_and_the_batch_goes_on() -> None:
    results = list(pool.analyse([PE64, PE64], explode))
    assert [r.refusal for r in results] == [
        report.Refusal(report.INTERNAL_ERROR, "RuntimeError: boom")
    ] * 2


def test_a_replacement_worker_that_dies_at_once_refuses_only_that_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def dead(analyse_one: pool.Analyse) -> pool._Worker:
        parent, child = multiprocessing.Pipe()
        child.close()
        process = multiprocessing.Process(target=int)
        process.start()
        process.join()
        return pool._Worker(process, parent)

    monkeypatch.setattr(pool, "_start", dead)
    results = list(pool.analyse([PE64], report.analyse))
    assert [r.refusal for r in results] == [
        report.Refusal(report.UNREADABLE, "the analysis process ended abruptly")
    ]
