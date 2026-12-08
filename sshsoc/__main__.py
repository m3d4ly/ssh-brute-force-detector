import argparse
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from .detection import BruteForceDetector, CompromiseDetector, DetectionEngine, UserEnumerationDetector
from .parser import EventType, LogEntry, LogParser
from .report import statistics, write_report


def positive(text):
    value = int(text)
    if not 1 <= value <= 1000000:
        raise argparse.ArgumentTypeError("choisir un entier entre 1 et 1 000 000")
    return value


def run(args):
    parser = LogParser(args.year)
    if not args.log.is_file():
        raise ValueError("journal introuvable ou chemin différent d’un fichier")
    if args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
        raise ValueError("choisir un dossier de sortie vide ou un nouveau dossier")
    analyzed = datetime.now(timezone.utc)
    with TemporaryDirectory() as tmp, closing(sqlite3.connect(Path(tmp) / "events.sqlite")) as db:
        db.execute("CREATE TABLE events(stamp TEXT, ip TEXT, user TEXT, kind TEXT, n INTEGER)")
        db.executemany("INSERT INTO events VALUES(?,?,?,?,?)",
                       ((e.date.isoformat(), e.ip, e.user, e.kind.value, e.count)
                        for e in parser.parse(args.log)))
        db.execute("CREATE INDEX chronological ON events(stamp)")

        def entries():
            for stamp, ip, user, kind, count in db.execute(
                "SELECT stamp, ip, user, kind, n FROM events ORDER BY stamp,rowid"
            ):
                yield LogEntry(datetime.fromisoformat(stamp), ip, user, EventType(kind), count)

        engine = DetectionEngine([BruteForceDetector(args.threshold, args.window),
                                  UserEnumerationDetector(args.users),
                                  CompromiseDetector(args.threshold, args.window)])
        alerts = engine.run(entries)
        stats = statistics(db)
    args.out.mkdir(parents=True, exist_ok=True)
    write_report(args.out, args.log, parser, analyzed, alerts, stats, args)
    print(f"{parser.read} lignes, {parser.recognized} reconnues, {len(alerts)} alertes. "
          f"Rapport : {args.out / 'rapport.html'}")


def main():
    cli = argparse.ArgumentParser(description="Analyse hors ligne d’un journal SSH.",
                                  formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    cli.add_argument("log", type=Path, help="journal syslog OpenSSH en texte brut")
    cli.add_argument("--out", type=Path, default=Path("resultats"), help="dossier de sortie vide")
    cli.add_argument("--threshold", type=positive, default=5, help="seuil d’échecs par IP")
    cli.add_argument("--window", type=positive, default=5, help="fenêtre temporelle en minutes")
    cli.add_argument("--users", type=positive, default=5, help="seuil de comptes distincts")
    cli.add_argument("--year", type=int, default=2024, help="année du premier mois")
    args = cli.parse_args()
    if not 1 <= args.year <= 9998:
        cli.error("année initiale hors limites (1 à 9998)")
    try:
        run(args)
    except (OSError, ValueError, sqlite3.Error) as error:
        cli.exit(2, f"Erreur : {error}\n")


if __name__ == "__main__":
    main()
