# Détection d’attaques par force brute dans les logs SSH

Outil Python d’analyse hors ligne pour un analyste SOC. Pour consulter les résultats immédiatement, ouvrir **validation/complet/rapport.html** ou **exemple/rapport.html** après extraction du ZIP. Les deux PNG de chaque dossier accompagnent son rapport. La note d’interprétation se trouve dans **analyse_critique.pdf**.

## Plan de réalisation

1. Examiner la provenance et le format des journaux, y compris les répétitions syslog.
2. Transformer les lignes reconnues en objets immuables et conserver les compteurs de lecture.
3. Détecter la force brute, l’énumération et les réussites précédées d’échecs. Tester chaque seuil.
4. Calculer les statistiques et l’empreinte du journal, produire les graphiques et classer les alertes.
5. Auditer le code, valider le projet sur le fichier complet et interpréter les résultats.

## Exécution sur macOS ou Linux

Depuis le dossier contenant ce README, avec Python 3.10 ou supérieur (validation sous Python 3.12) :

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m sshsoc data/SSH_2k.log --out mon_rapport
```

Ouvrir ensuite `mon_rapport/rapport.html`. L’export `alertes.json` contient les mêmes alertes dans le même ordre. Chaque analyse écrit dans un dossier vide ou neuf. Pour reproduire la validation complète avec l’archive source incluse :

```bash
tar -xzf data/SSH.tar.gz -C data SSH.log
python -m sshsoc data/SSH.log --threshold 5 --window 5 --users 5 --year 2024 --out mon_rapport_complet
python -m pytest -q
python -m bandit -r sshsoc
```

| Option | Défaut | Effet |
|---|---:|---|
| `--threshold` | 5 | Nombre minimal d’échecs, commun aux règles de force brute et de compromission possible |
| `--window` | 5 | Durée en minutes. Un échec datant exactement de cinq minutes compte |
| `--users` | 5 | Comptes distincts en échec depuis une IP, sur la période analysée |
| `--year` | 2024 | Année conventionnelle du premier mois. Le passage de décembre à janvier incrémente l’année |
| `--out` | resultats | Dossier du rapport, des graphiques et du JSON |

## Organisation et conventions

- **sshsoc/parser.py** utilise pathlib, un générateur et des expressions régulières. Une ligne reconnue donne un LogEntry immuable. Le quatrième événement, « Invalid user », indique un nom rejeté avant l’authentification. Il est compté séparément pour éviter de doubler un échec ultérieur. Les lignes de session, PAM redondantes, mal formées ou non prises en charge entrent dans le compteur des lignes ignorées.
- **sshsoc/detection.py** contient l’interface abstraite et les trois règles. La force brute produit une alerte à chaque franchissement du seuil. L’énumération produit une alerte par IP, au premier franchissement de K. Une réussite termine la série d’échecs suivie par le détecteur de compromission. La corrélation utilise l’IP, même si le compte change. La sévérité décroissante puis la date de déclenchement croissante déterminent l’ordre des alertes.
- **sshsoc/__main__.py** construit un index SQLite temporaire sur disque pour traiter les événements dans l’ordre chronologique, avec l’ordre des lignes comme second critère. Chaque détecteur relit cet index. Chaque entrée en fenêtre est ajoutée et retirée au plus une fois par détecteur. Il faut de l’espace temporaire pour les événements reconnus et l’index.
- **sshsoc/report.py** calcule les statistiques avec pandas par lots de 20 000 lignes. Les classements portent sur les échecs. Le graphique horaire additionne échecs et réussites par heure du journal. Une répétition explicite de M échecs contribue M tentatives à la date du résumé. L’empreinte SHA-256 couvre tous les octets lus, y compris ceux des lignes ignorées.
- **tests/** couvre les motifs, les lignes invalides, le changement d’année, le hachage, les limites des règles, la séparation des IP, le classement, les journaux vides et le parcours complet jusqu’au rapport. **audit/bandit.json** conserve l’audit du code applicatif et **validation/pytest.txt** la sortie des tests.

## Résultats reproduits

| Journal | Lignes lues | Reconnues | Ignorées | Échecs pondérés | Réussites | Critiques | Élevées | Moyennes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Échantillon | 2 000 | 632 | 1 368 | 527 | 1 | 0 | 12 | 4 |
| Complet | 655 147 | 211 968 | 443 179 | 344 438 | 182 | 1 | 1 303 | 154 |

Le journal complet se termine par une ligne sans caractère de fin de ligne. Le parseur la compte. Les totaux d’événements pondérés incluent les répétitions, ce qui explique qu’ils puissent dépasser le nombre de lignes reconnues.

## Données et références

Données utilisées à des fins pédagogiques. Attribution : équipe LogPAI, *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics*. L’échantillon distribué sous le nom OpenSSH_2k.log est fourni ici sous le nom SSH_2k.log employé dans l’énoncé.

- [Projet Loghub et conditions d’utilisation](https://github.com/logpai/loghub)
- [Échantillon OpenSSH de LogPAI](https://github.com/logpai/logparser/blob/main/data/loghub_2k/OpenSSH/OpenSSH_2k.log)
- [Archive complète Loghub sur Zenodo](https://zenodo.org/records/3227177/files/SSH.tar.gz)
- [Documentation OpenSSH Server d’Ubuntu](https://ubuntu.com/server/docs/openssh-server/)
