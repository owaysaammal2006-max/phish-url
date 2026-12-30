def verifier_listes(domain):
    """Vérifie le domaine dans whitelist.txt / blacklist.txt. Renvoie (score, raisons)."""
    score = 0
    raisons = []

    # TODO (Squad 4) :
    # - créer whitelist.txt et blacklist.txt sur la branche squad-intel
    # - lire ces fichiers pour repérer les domaines sûrs ou connus comme malveillants
    # - bonus : vérifier sur un flux public (ex: OpenPhish)

    return score, raisons


if __name__ == "__main__":
    print(verifier_listes("cih.ma"))
