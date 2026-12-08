from abc import ABC, abstractmethod
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import IntEnum

from .parser import EventType, FAILURES


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True, slots=True)
class Alert:
    severity: Severity
    rule: str
    ip: str
    count: int
    start: datetime
    end: datetime
    description: str


class Detector(ABC):
    @abstractmethod
    def detect(self, entries) -> list[Alert]:
        """Analyser un itérable chronologique, avec un état neuf à chaque appel."""


class FailureWindow:
    def __init__(self, minutes):
        self.span = timedelta(minutes=minutes)
        self.groups = defaultdict(deque)
        self.counts = defaultdict(int)

    def advance(self, entry):
        group = self.groups[entry.ip]
        while group and entry.date - group[0][0] > self.span:
            _, count = group.popleft()
            self.counts[entry.ip] -= count
        before = self.counts[entry.ip]
        if entry.kind in FAILURES:
            group.append((entry.date, entry.count))
            self.counts[entry.ip] += entry.count
        return group, before, self.counts[entry.ip]


class BruteForceDetector(Detector):
    def __init__(self, threshold=5, window=5):
        self.threshold, self.window = threshold, window

    def detect(self, entries):
        tracker = FailureWindow(self.window)
        alerts = []
        for entry in entries:
            if entry.kind in FAILURES:
                group, before, after = tracker.advance(entry)
                if before < self.threshold <= after:
                    alerts.append(Alert(Severity.HIGH, "Force brute", entry.ip, after,
                                        group[0][0], entry.date, "Seuil d’échecs franchi dans la fenêtre."))
        return alerts


class UserEnumerationDetector(Detector):
    def __init__(self, users=5):
        self.users = users

    def detect(self, entries):
        seen, starts, counts, finished = defaultdict(set), {}, defaultdict(int), set()
        alerts = []
        for entry in entries:
            ip = entry.ip
            if ip in finished or entry.kind not in FAILURES:
                continue
            starts.setdefault(ip, entry.date)
            seen[ip].add(entry.user)
            counts[ip] += entry.count
            if len(seen[ip]) >= self.users:
                alerts.append(Alert(Severity.MEDIUM, "Énumération", ip, counts[ip], starts[ip],
                                    entry.date, f"{self.users} comptes distincts en échec."))
                finished.add(ip)
                del seen[ip]
        return alerts


class CompromiseDetector(Detector):
    def __init__(self, threshold=5, window=5):
        self.threshold, self.window = threshold, window

    def detect(self, entries):
        tracker = FailureWindow(self.window)
        alerts = []
        for entry in entries:
            if entry.kind not in FAILURES and entry.kind != EventType.SUCCESS:
                continue
            group, _, total = tracker.advance(entry)
            if entry.kind == EventType.SUCCESS:
                if total >= self.threshold:
                    alerts.append(Alert(Severity.CRITICAL, "Compromission possible", entry.ip,
                                        total + 1, group[0][0], entry.date,
                                        f"Une réussite suit {total} échecs depuis la même IP."))
                group.clear()
                tracker.counts[entry.ip] = 0
        return alerts


class DetectionEngine:
    def __init__(self, detectors):
        self.detectors = detectors

    def run(self, entries_factory):
        # Une nouvelle lecture du flux trié pour chaque règle évite de le dupliquer en RAM.
        alerts = [alert for rule in self.detectors for alert in rule.detect(entries_factory())]
        return sorted(alerts, key=lambda a: (-a.severity, a.end, a.ip, a.rule))
