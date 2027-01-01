import argparse
from colorama import Fore, Style, init

from lexique import analyser_lexique
from reseau import analyser_reseau
from blacklist import verifier_listes

init(autoreset=True)


def analyser_une_url(url):
    domain, score_lex, raisons_lex = analyser_lexique(url)
    score_net, raisons_net = analyser_reseau(url, domain)
    score_intel, raisons_intel = verifier_listes(domain)

    score = score_lex + score_net + score_intel
    raisons = raisons_lex + raisons_net + raisons_intel

    print(f"\nAnalyse de : {Fore.CYAN}{url}{Style.RESET_ALL}")
    print(f"Domaine    : {domain}")

    # TODO (Membre 2) : passer sur /10 avec min(score, 10) et seuils 0-2 / 3-5 / 6-10
    if score <= 1:
        label = "PROBABLEMENT SÛR"
        couleur = Fore.GREEN
    elif score <= 3:
        label = "SUSPECT"
        couleur = Fore.YELLOW
    else:
        label = "TRÈS SUSPECT / PHISHING PROBABLE"
        couleur = Fore.RED

    verdict = f"{couleur}{label} (Score : {score}){Style.RESET_ALL}"
    print(f"Verdict    : {verdict}\n")

    if raisons:
        print("Détails des alertes :")
        for r in raisons:
            print(f"  - {r}")
    else:
        print("Aucune alerte détectée pour le moment.")

    return {
        "url": url,
        "domain": domain,
        "score": score,
        "verdict": label,
        "raisons": raisons,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Détecteur d'URLs de phishing — Club GCDSTE"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--url", help="URL à analyser (ex: https://cih.ma)"
    )
    group.add_argument(
        "--file", help="Fichier contenant une liste d'URLs à analyser"
    )
    # TODO (Ismail) : ajouter l'option --output pour exporter en .txt ou .csv
    args = parser.parse_args()

    if args.file:
        resultats = []
        # TODO (Membre 1) : compléter la robustesse (fichier vide, lignes '#' et URLs invalides)
        try:
            with open(args.file, "r", encoding="utf-8") as f:
                for ligne in f:
                    url = ligne.strip()
                    if not url:
                        continue
                    res = analyser_une_url(url)
                    resultats.append(res)
        except FileNotFoundError:
            print(f"{Fore.RED}Erreur : le fichier '{args.file}' est introuvable.{Style.RESET_ALL}")
            return
        # TODO (Membre 2) : afficher le récapitulatif (Sûr / Suspect / Phishing) depuis `resultats`
        # TODO (Ismail) : exporter `resultats` si args.output est fourni
        return

    url = args.url.strip()
    analyser_une_url(url)


if __name__ == "__main__":
    main()
