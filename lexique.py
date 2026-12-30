from urllib.parse import urlparse
import ipaddress
from difflib import get_close_matches

def analyser_lexique(url):
    """Analyse la forme de l'URL et renvoie (domain, score, raisons)."""
    score = 0
    raisons = []

    # TODO (Squad 2) : ajouter les vérifications lexicales :
    #-domain
    p = urlparse(url)
    domain = p.hostname
    if not domain:
        return None, 0, ["URL invalide ou domaine introuvable"]
    domain = domain.lower()

    # - absence de HTTPS
    if p.scheme.lower() !="https":
        score+=1
        raisons.append("L'absance du protocole HTTPS")
    
    # - présence de '@'
    if "@" in p.netloc:
        score+=2
        raisons.append("Presence du arobase @ est suspecte")

    # - adresse IP à la place du domaine
    try:
        ipaddress.ip_address(domain)
        score+=2
        raisons.append("Le domaine est une adresse IP")
    except ValueError:
        pass
    
    # - tirets multiples, chiffres, longueur excessive
#-tiret multiples
    if domain.count("-")>=2:
        score+=1
        raisons.append("Presence de plusieurs tirets dans le domaine")
#-chiffres
    if any(c.isdigit() for c in domain):
        score+=1
        raisons.append("Presence de chiffres dans le domain")
#-longueur- excessive
    if len(domain)>25:
        score+=1
        raisons.append("le domaine est tres long")

    # - mots-clés suspects (login, verify, cih, orange...) et typosquatting
#-mots suspects
    mots_suspects=["login","verify","secure","password","verification","update","signin","account"]
    for mot in mots_suspects:
        if mot in domain:
            score+=1
            raisons.append(f"Mot suspect detecte : {mot}")
            break
#-typosquatting
    marques=["cih","orange","paypal","google","amazon"]
    parties = domain.split(".")

    for partie in parties:
        correspondance = get_close_matches(partie, marques, n=1, cutoff=0.80)
        
        if correspondance and partie != correspondance[0]:
            score += 2
            raisons.append(f"Domaine ressemblant à la marque : {correspondance[0]}")
            break

    return domain, score, raisons


if __name__ == "__main__":
    print(analyser_lexique("http://cih-verification-maroc.com"))
