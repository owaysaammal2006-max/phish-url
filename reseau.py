def analyser_reseau(url, domain):
    """Analyse WHOIS, SSL et raccourcisseurs. Renvoie (score, raisons)."""
    score = 0
    raisons = []

    # TODO (Squad 3) : implémenter :
    # - calcul de l'âge du domaine via python-whois (avec try/except)
    # - barème avec if / elif / elif (None, < 30 jours, < 180 jours)
    # - vérification du certificat SSL
    # - détection des raccourcisseurs (bit.ly, tinyurl...)

    return score, raisons


if __name__ == "__main__":
    print(analyser_reseau("https://cih.ma", "cih.ma"))
