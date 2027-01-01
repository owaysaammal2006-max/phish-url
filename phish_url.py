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

    if score <= 1:
        verdict = f"{Fore.GREEN}PROBABLEMENT SÛR (Score : {score}){Style.RESET_ALL}"
    elif score <= 3:
        verdict = f"{Fore.YELLOW}SUSPECT (Score : {score}){Style.RESET_ALL}"
    else:
        verdict = f"{Fore.RED}TRÈS SUSPECT / PHISHING PROBABLE (Score : {score}){Style.RESET_ALL}"

    print(f"Verdict    : {verdict}\n")

    if raisons:
        print("Details des alertes: ")
        for r in raisons:
            print(f" -{r}")
    else:
        print("Aucune alerte détectée pour le moment.")

def main():
    parser = argparse.ArgumentParser(
        description="Détecteur d'URLs de phishing — Club GCDSTE"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--url", help="URL a analyser (ex: https://cih.ma)"
    )
    group.add_argument(
        "--file", help="Fichier contenant une liste dURL a analyser"
    )
    # TODO (Squad 1) : ajouter l'option --file et l'export du rapport
    args = parser.parse_args()
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as f:
                for ligne in f:
                    url = ligne.strip()
                    if not url:
                        continue
                    analyser_une_url(url)
        except FileNotFoundError:
            print(f"{Fore.RED}Erreur : le fichier '{args.file}' est introuvable.{Style.RESET_ALL}")    
        return

    url = args.url.strip()
    analyser_une_url(url) 
       
if __name__ == "__main__":
    main()
