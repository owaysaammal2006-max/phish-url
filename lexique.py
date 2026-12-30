from urllib.parse import urlparse


def analyser_lexique(url):
    """Analyse la forme de l'URL et renvoie (domain, score, raisons)."""
    score = 0
    raisons = []

    p = urlparse(url)
    domain = p.netloc or p.path.split("/")[0]

    # TODO (Squad 2) : ajouter les vérifications lexicales :
    # - absence de HTTPS
    # - présence de '@'
    # - adresse IP à la place du domaine
    # - tirets multiples, chiffres, longueur excessive
    # - mots-clés suspects (login, verify, cih, orange...) et typosquatting

    return domain, score, raisons


if __name__ == "__main__":
    print(analyser_lexique("http://cih-verification-maroc.com"))
