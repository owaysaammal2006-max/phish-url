# Phish-URL — Club GCDSTE (ENSA Marrakech)

Outil Python modulaire de détection d'URLs de phishing.

## Architecture & Squads

| Squad | Branche | Fichier(s) |
| :--- | :--- | :--- |
| Squad 1 — Core & CLI | `main` | `phish_url.py` |
| Squad 2 — Analyse Lexicale | `squad-lexique` | `lexique.py` |
| Squad 3 — Réseau & WHOIS | `squad-reseau` | `reseau.py` |
| Squad 4 — Threat Intel | `squad-intel` | `blacklist.py` (`whitelist.txt`, `blacklist.txt`) |
| Squad 5 — QA, Data & Pitch | `squad-qa` | `tests.py`, `README.md` |

## Règles Git
1. Chaque Squad travaille **uniquement sur sa propre branche**.
2. Aucune modification directe sur `main` : tout passe par une **Pull Request** validée par le Chef de Projet.
3. Toutes les fonctions d'analyse respectent le contrat de retour `(score, raisons)` (et `(domain, score, raisons)` pour `analyser_lexique`).

## Installation rapide
```bash
python3 -m venv venv
source venv/bin/activate  # Windows : venv\Scripts\activate
pip install -r requirements.txt
python phish_url.py --help
