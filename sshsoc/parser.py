"""Lecture en flux des journaux OpenSSH au format syslog classique."""
import re
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
from typing import Iterator

MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
HEADER = re.compile(r"^(\w{3})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d) \S+ sshd(?:\[\d+\])?: (.*)$")
AUTH = re.compile(r"(Failed password|Accepted (?:password|publickey|keyboard-interactive/pam)) for (invalid user )?(\S+) from (\S+) port \d+(?:\s.*)?")
INVALID = re.compile(r"Invalid user (\S+) from (\S+)(?: port \d+)?")
REPEAT = re.compile(r"message repeated (\d{1,6}) times: \[ (.+?)\s*\]")


class EventType(str, Enum):
    FAILED = "échec"
    FAILED_INVALID = "échec (compte invalide)"
    SUCCESS = "réussite"
    INVALID = "signalement de compte invalide"


FAILURES = {EventType.FAILED, EventType.FAILED_INVALID}


@dataclass(frozen=True, slots=True)
class LogEntry:
    date: datetime
    ip: str
    user: str
    kind: EventType
    count: int = 1


def parse_message(message):
    count = 1
    if repeat := REPEAT.fullmatch(message):
        count, message = int(repeat[1]), repeat[2]
        if count < 1:
            return None
    if match := AUTH.fullmatch(message):
        action, invalid, user, addr = match.groups()
        kind = EventType.SUCCESS
        if action == "Failed password":
            kind = EventType.FAILED_INVALID if invalid else EventType.FAILED
    elif match := INVALID.fullmatch(message):
        user, addr = match.groups()
        kind = EventType.INVALID
    else:
        return None
    return str(ip_address(addr)), user, kind, count


class LogParser:
    def __init__(self, year=2024):
        self.year = year
        self.read = self.recognized = self.ignored = 0
        self.digest = ""

    def parse(self, path: Path) -> Iterator[LogEntry]:
        self.read = self.recognized = self.ignored = 0
        self.digest = ""
        year, month = self.year, None
        digest = sha256()
        # Les mêmes octets alimentent l’empreinte et le parseur.
        with path.open("rb") as stream:
            for raw in stream:
                digest.update(raw)
                self.read += 1
                try:
                    match = HEADER.fullmatch(raw.decode().rstrip())
                    if not match:
                        raise ValueError
                    mon = MONTHS.index(match[1]) + 1
                    candidate = year + int(month == 12 and mon == 1)
                    date = datetime(candidate, mon, *map(int, match.groups()[1:5]))
                    year, month = candidate, mon
                    fields = parse_message(match[6])
                    if fields is None:
                        raise ValueError
                except ValueError:
                    self.ignored += 1
                    continue
                self.recognized += 1
                yield LogEntry(date, *fields)
        self.digest = digest.hexdigest()
