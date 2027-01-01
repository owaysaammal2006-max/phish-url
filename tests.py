from lexique import analyser_lexique
from reseau import analyser_reseau
from blacklist import verifier_listes

dataset = [

    # 10 URLs légitimes
    {"url": "https://www.google.com", "label": 0},
    {"url": "https://www.wikipedia.org", "label": 0},
    {"url": "https://www.microsoft.com", "label": 0},
    {"url": "https://www.python.org", "label": 0},
    {"url": "https://www.github.com", "label": 0},
    {"url": "https://www.mozilla.org", "label": 0},
    {"url": "https://www.un.org", "label": 0},
    {"url": "https://www.who.int", "label": 0},
    {"url": "https://www.orange.ma", "label": 0},
    {"url": "https://www.wikipedia.fr", "label": 0},

    # 10 URLs phishing simulées
    {"url": "http://paypal-verification.example", "label": 1},
    {"url": "http://google-security.example", "label": 1},
    {"url": "http://cih-verification.example", "label": 1},
    {"url": "http://orange-login.example", "label": 1},
    {"url": "http://microsoft-account.example", "label": 1},
    {"url": "http://bank-update.example", "label": 1},
    {"url": "http://secure-payment.example", "label": 1},
    {"url": "http://account-confirmation.example", "label": 1},
    {"url": "http://login-validation.example", "label": 1},
    {"url": "http://password-update.example", "label": 1}
    ]
def tester_url(url):

    domain, score_lex, raisons_lex = analyser_lexique(url)

    score_net, raisons_net = analyser_reseau(url, domain)

    score_intel, raisons_intel = verifier_listes(domain)

    score_total = min(score_lex + score_net + score_intel, 10)

    if score_total <= 2:
        verdict = "FAIBLE"

    elif score_total <= 5:
        verdict = "MOYEN"

    else:
        verdict = "ÉLEVÉ"

    return score_total, verdict
def calculer_metriques(resultats):
    TP = TN = FP = FN = 0

    for resultat in resultats:
        label_reel = resultat["label"]
        detectee = resultat["verdict"] == "ÉLEVÉ"

        if label_reel == 1 and detectee:
            TP += 1
        elif label_reel == 1:
            FN += 1
        elif detectee:
            FP += 1
        else:
            TN += 1

    taux_detection = 100 * TP / (TP + FN) if TP + FN > 0 else 0
    taux_fp = 100 * FP / (FP + TN) if FP + TN > 0 else 0

    print("TP :", TP, "| TN :", TN, "| FP :", FP, "| FN :", FN)
    print(f"Taux de détection : {taux_detection:.2f} %")
    print(f"Taux de faux positifs : {taux_fp:.2f} %")
def lancer_benchmark():
    resultats = []    # 1. créer la liste vide

    for element in dataset:
        url = element["url"]
        label_reel = element["label"]

        score, verdict = tester_url(url)

        print("URL :", url)
        print("Label réel :", label_reel)
        print("Score :", score)
        print("Verdict :", verdict)

        resultats.append({"label": label_reel, "verdict": verdict})

    calculer_metriques(resultats)

if __name__ == "__main__":
    lancer_benchmark()
