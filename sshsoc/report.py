import html
import json
from collections import Counter
from dataclasses import asdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from .parser import EventType, FAILURES


def statistics(db):
    ips, users, hours = Counter(), Counter(), Counter()
    invalid = success = notices = 0
    query = "SELECT stamp, ip, user, kind, n FROM events"
    for frame in pd.read_sql_query(query, db, chunksize=20000):
        failed = frame[frame.kind.isin([k.value for k in FAILURES])]
        ips.update(failed.groupby("ip").n.sum().to_dict())
        users.update(failed.groupby("user").n.sum().to_dict())
        success += int(frame.loc[frame.kind == EventType.SUCCESS.value, "n"].sum())
        notices += int(frame.loc[frame.kind == EventType.INVALID.value, "n"].sum())
        invalid += int(failed.loc[failed.kind == EventType.FAILED_INVALID.value, "n"].sum())
        attempts = frame[frame.kind != EventType.INVALID.value]
        hours.update(attempts.groupby(attempts.stamp.str.slice(11, 13)).n.sum().to_dict())
    return ips, users, hours, invalid, success, notices


def table(headers, rows):
    def cell(value):
        return html.escape(str(value), quote=True)
    head = "".join(f"<th>{cell(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell(v)}</td>" for v in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def chart(path, labels, values, title, xlabel, ylabel, horizontal=False):
    fig, ax = plt.subplots(figsize=(9, 4.8), layout="constrained")
    if horizontal:
        ax.barh(labels[::-1], values[::-1], color="#216581")
    else:
        ax.bar(labels, values, color="#216581")
    if not any(values):
        ax.text(.5, .5, "Aucune tentative correspondante", ha="center", transform=ax.transAxes)
    ax.set(title=title, xlabel=xlabel, ylabel=ylabel)
    fig.savefig(path, dpi=135)
    plt.close(fig)


def write_report(out, source, parser, analyzed, alerts, stats, args):
    ips, users, hours, invalid, success, notices = stats
    failures = sum(ips.values())
    top = ips.most_common(10)
    chart(out / "ip.png", [k for k, _ in top], [v for _, v in top],
          "Adresses à l’origine du plus grand nombre d’échecs", "Échecs (nombre)", "Adresse IP", True)
    labels = [f"{h:02d}" for h in range(24)]
    chart(out / "heures.png", labels, [hours[h] for h in labels],
          "Tentatives SSH par heure, toutes dates confondues", "Heure du journal", "Tentatives (nombre)")
    percent = f"{100*invalid/failures:.2f} %" if failures else "indéfinie (aucun échec)"
    counts = Counter(a.severity.name for a in alerts)
    rows = ((a.severity.name, a.rule, a.ip, a.count, a.start, a.end, a.description) for a in alerts)
    report = f"""<!doctype html><html lang="fr"><meta charset="utf-8"><title>Analyse SSH</title>
<style>body{{max-width:1080px;margin:3em auto;padding:0 1em;font:16px/1.55 system-ui;color:#183041}}
h1,h2{{color:#16556b}}table{{border-collapse:collapse}}th,td{{padding:.35em .65em;text-align:left;border-bottom:1px solid #ccc}}
img{{max-width:100%}}code{{overflow-wrap:anywhere}}</style><main>
<h1>Détection d’attaques dans les journaux SSH</h1>
<p>Source : {html.escape(source.name)} · Analyse UTC : {analyzed.isoformat(timespec='seconds')}<br>
SHA-256 : <code>{parser.digest}</code></p>
<h2>Bilan</h2><p>{parser.read} lignes lues · {parser.recognized} reconnues · {parser.ignored} ignorées.
Les répétitions explicites sont pondérées.</p><p>{failures} échecs · {success} réussites · {notices}
signalements de compte invalide. Parmi les échecs, {invalid} visent un compte invalide ({percent}).</p>
<p>Année initiale conventionnelle : {args.year}. Fenêtre inclusive : {args.window} min.
Seuil : {args.threshold} échecs. Énumération : {args.users} comptes sur toute la période.</p>
<h2>Origines et comptes ciblés</h2><img src="ip.png" alt="Classement des IP par échecs">
{table(["Adresse IP", "Échecs"],top)}{table(["Compte ciblé", "Échecs"], users.most_common(10))}
<h2>Répartition horaire</h2><img src="heures.png" alt="Nombre d’échecs et de réussites cumulés par heure">
<h2>Alertes ({len(alerts)})</h2>
{table(["Sévérité","Alertes"], ((s,counts[s]) for s in ["CRITICAL","HIGH","MEDIUM","LOW"]))}
{table(["Sévérité","Règle","Adresse IP","Événements","Début","Fin","Observation"],rows)}
<h2>Trois mesures de remédiation</h2><ol>
<li>Tester l’accès par clé avec un compte d’administration de secours, puis désactiver le mot de passe SSH lorsque tous les accès légitimes sont couverts. Une suite de mots de passe devinés perd alors son utilité.</li>
<li>Utiliser des comptes d’administration nominatifs avec élévation de privilèges et désactiver l’accès SSH direct de root. Cette mesure réduit l’exposition d’un compte privilégié au nom prévisible.</li>
<li>Limiter temporairement les nouvelles tentatives après des échecs répétés. Tester le seuil sur le trafic habituel et prévoir une procédure de déblocage pour les passerelles partagées.</li>
</ol></main></html>"""
    (out / "rapport.html").write_text(report, encoding="utf-8")
    payload = [dict(asdict(a), severity=a.severity.name) for a in alerts]
    (out / "alertes.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
