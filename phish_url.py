import argparse
from colorama import Fore, Style, init

from lexique import analyser_lexique
from reseau import analyser_reseau
from blacklist import verifier_listes

init(autoreset=True)


def main():
    parser = argparse.ArgumentParser(
        description="Détecteur d'URLs de phishing — Club GCDSTE"
    )
    parser.add_argument(
        "--url", required=True, help="URL à analyser (ex: https://cih.ma)"
    )
    # TODO (Squad 1) : ajouter l'option --file et l'export du rapport

    args = parser.parse_args()
    url = args.url.strip()

    domain, score_lex, raisons_lex = analyser_lexique(url)
    score_net, raisons_net = analyser_reseau(url, domain)
    score_intel, raisons_intel = verifier_listes(domain)

    score = score_lex + score_net + score_intel
    raisons = raisons_lex + raisons_net + raisons_intel

    print(f"\nAnalyse de : {Fore.CYAN}{url}{Style.RESET_ALL}")
    print(f"Domaine    : {domain}")

    if score <= 1:
        verdict = f"{Fore.GREEN}PROBABLEMENT SÛR (Score : {score}){Style.RESET_ALL}"
    elif score <= 3:
        verdict = f"{Fore.YELLOW}SUSPECT (Score : {score}){Style.RESET_ALL}"
    else:
        verdict = f"{Fore.RED}TRÈS SUSPECT / PHISHING PROBABLE (Score : {score}){Style.RESET_ALL}"

    print(f"Verdict    : {verdict}\n")

    if raisons:
        print("Détails des alertes :")
        for r in raisons:
            print(f"  - {r}")
    else:
        print("Aucune alerte détectée pour le moment.")


if __name__ == "__main__":
    main()
