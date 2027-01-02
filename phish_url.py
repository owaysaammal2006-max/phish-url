import argparse
import csv
from pathlib import Path

from colorama import Fore, Style, init

from lexique import analyser_lexique
from reseau import analyser_reseau
from blacklist import verifier_listes

init(autoreset=True)


def analyser(url):
    domain, score_lex, raisons_lex = analyser_lexique(url)
    score_net, raisons_net = analyser_reseau(url, domain)
    score_intel, raisons_intel = verifier_listes(domain)

    score = score_lex + score_net + score_intel

    if score <= 1:
        verdict, couleur = "PROBABLEMENT SÛR", Fore.GREEN
    elif score <= 3:
        verdict, couleur = "SUSPECT", Fore.YELLOW
    else:
        verdict, couleur = "TRÈS SUSPECT / PHISHING PROBABLE", Fore.RED

    return {
        "url": url,
        "domain": domain,
        "score": min(score, 10),
        "verdict": verdict,
        "couleur": couleur,
        "raisons": raisons_lex + raisons_net + raisons_intel,
    }


def afficher(r):
    print(f"\nAnalyse de : {Fore.CYAN}{r['url']}{Style.RESET_ALL}")
    print(f"Domaine    : {r['domain']}")
    print(f"Verdict    : {r['couleur']}{r['verdict']} (Score : {r['score']}/10)\n")

    if r["raisons"]:
        print("Détails des alertes :")
        for raison in r["raisons"]:
            print(f"  - {raison}")
    else:
        print("Aucune alerte détectée pour le moment.")


def exporter(resultats, chemin):
    if chemin.suffix.lower() == ".csv":
        with chemin.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["URL", "Domaine", "Score /10", "Verdict", "Raisons"])
            for r in resultats:
                writer.writerow([r["url"], r["domain"], r["score"],
                                 r["verdict"], " | ".join(r["raisons"])])
    else:
        with chemin.open("w", encoding="utf-8") as f:
            for r in resultats:
                f.write(f"URL     : {r['url']}\n")
                f.write(f"Domaine : {r['domain']}\n")
                f.write(f"Score   : {r['score']}/10\n")
                f.write(f"Verdict : {r['verdict']}\n")
                f.write(f"Raisons : {' | '.join(r['raisons']) or 'Aucune'}\n\n")


def main():
    parser = argparse.ArgumentParser(
        description="Détecteur d'URLs de phishing — Club GCDSTE"
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--url", help="URL à analyser (ex: https://cih.ma)")
    source.add_argument("--file", help="Fichier texte : une URL par ligne")
    parser.add_argument("--output", help="Export des résultats (.txt ou .csv)")

    args = parser.parse_args()

    if args.output:
        if not args.file:
            parser.error("--output s'utilise avec --file")
        if Path(args.output).suffix.lower() not in (".txt", ".csv"):
            parser.error("--output doit se terminer par .txt ou .csv")

    if args.url:
        afficher(analyser(args.url.strip()))
        return

    try:
        lignes = Path(args.file).read_text(encoding="utf-8-sig").splitlines()
    except OSError as e:
        parser.error(f"impossible de lire le fichier : {e}")

    resultats = []
    for url in (ligne.strip() for ligne in lignes):
        if not url:
            continue
        try:
            r = analyser(url)
        except Exception as e:
            print(f"{Fore.RED}Erreur pour {url} : {e}")
            continue
        afficher(r)
        resultats.append(r)

    if args.output:
        exporter(resultats, Path(args.output))
        print(f"\n{len(resultats)} résultat(s) exporté(s) dans {args.output}")


if __name__ == "__main__":
    main()