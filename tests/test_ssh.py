import hashlib
import json
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from sshsoc.__main__ import run
from sshsoc.detection import BruteForceDetector, CompromiseDetector, DetectionEngine, UserEnumerationDetector
from sshsoc.parser import EventType as E, LogEntry, LogParser

PREFIX = "Dec 31 23:59:59 host sshd[1]: "
IP = "192.0.2.1"
FAILED = "Failed password for root from 192.0.2.1 port 22 ssh2"


@pytest.mark.parametrize("message,kind,user,ip,count", [
    (FAILED, E.FAILED, "root", IP, 1),
    ("Failed password for invalid user bob from ::1 port 22 ssh2", E.FAILED_INVALID, "bob", "::1", 1),
    ("Accepted publickey for a from ::1 port 42 ssh2: RSA SHA256:x", E.SUCCESS, "a", "::1", 1),
    ("Accepted password for a from ::1 port 1 ssh2", E.SUCCESS, "a", "::1", 1),
    ("Invalid user b from ::1", E.INVALID, "b", "::1", 1),
    (f"message repeated 5 times: [ {FAILED}]", E.FAILED, "root", IP, 5),
])
def test_parse(tmp_path, message, kind, user, ip, count):
    path = tmp_path / "log"
    path.write_text(PREFIX + message)
    assert list(LogParser().parse(path)) == [LogEntry(datetime(2024, 12, 31, 23, 59, 59), ip, user, kind, count)]


def test_counts_hash_rollover(tmp_path):
    path = tmp_path / "log"
    raw = (PREFIX + FAILED + "\ninvalid\n" + PREFIX + FAILED.replace(IP, "bad") +
           "\nJan  1 00:00:00 host sshd: " + FAILED).encode() + b"\n\xff"
    path.write_bytes(raw)
    p = LogParser()
    a, b = p.parse(path)
    assert b.date.year == a.date.year + 1
    assert (p.read, p.recognized, p.ignored, p.digest) == (5, 2, 3, hashlib.sha256(raw).hexdigest())


def ev(sec, user="a", kind=E.FAILED, ip=IP):
    return LogEntry(datetime(2024, 1, 1) + timedelta(seconds=sec), ip, user, kind)


@pytest.mark.parametrize("seconds,n", [([0], 0), ([0, 60], 1), ([0, 61], 0),
                                       ([0, 1, 2], 1), ([0, 1, 62, 63], 2)])
def test_brute(seconds, n):
    assert len(BruteForceDetector(2, 1).detect(map(ev, seconds))) == n


@pytest.mark.parametrize("names,n", [("aa", 0), ("ab", 1), ("abc", 1)])
def test_enum(names, n):
    assert len(UserEnumerationDetector(2).detect(ev(i, u) for i, u in enumerate(names))) == n


@pytest.mark.parametrize("last,ip,n", [(60, IP, 1), (61, IP, 0), (60, "::1", 0)])
def test_compromise(last, ip, n):
    events = [ev(0), ev(1), ev(last, kind=E.SUCCESS, ip=ip), ev(last+1, kind=E.SUCCESS, ip=ip)]
    found = CompromiseDetector(2, 1).detect(events)
    assert len(found) == n
    if found:
        assert found[0].count == 3


def test_isolation_and_no_double_count():
    stream = [ev(0), ev(1, "b", E.INVALID), ev(2, "b", ip="::1")]
    engine = DetectionEngine([BruteForceDetector(2), UserEnumerationDetector(2), CompromiseDetector(2)])
    assert engine.run(lambda: iter(stream)) == []


@pytest.mark.parametrize("empty", [True, False])
def test_report_end_to_end(tmp_path, empty):
    path = tmp_path / "events"
    messages = [(2, "Accepted password for root from 192.0.2.1 port 3 ssh2"), (0, FAILED),
                (1, FAILED.replace("root", "invalid user <x>"))]
    path.write_text("" if empty else "\n".join(f"Feb  3 00:00:0{s} h sshd: {m}" for s, m in messages))
    out = tmp_path / "out"
    run(SimpleNamespace(log=path, out=out, threshold=2, window=1, users=2, year=2024))
    rows = json.loads((out/"alertes.json").read_text())
    assert [r["severity"] for r in rows] == ([] if empty else ["CRITICAL", "HIGH", "MEDIUM"])
    report = (out/"rapport.html").read_text()
    assert ("aucun échec" if empty else "50.00 %") in report
    assert "<x>" not in report
    assert all((out/name).stat().st_size for name in ["heures.png", "ip.png"])
