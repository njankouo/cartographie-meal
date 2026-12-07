# =====================================================================
#  MEAL Afrique : envoi de la synthèse d'un débat aux membres qui y ont participé
#  À placer à côté de models.py : <votre_app>/synthese.py
#
#  Un e-mail personnel par membre (HTML + texte brut), avec en pièces jointes :
#    - le document de synthèse téléversé par l'équipe (PDF, Word…) ;
#    - si l'équipe le demande, le document d'origine du débat.
#  Chaque envoi est tracé dans EnvoiSynthese (envoyé / échec), pour savoir qui a déjà reçu quoi.
# =====================================================================
import logging
import mimetypes
from pathlib import Path

from django.conf import settings
from django.core.mail import EmailMultiAlternatives, get_connection
from django.core.validators import validate_email
from django.template.loader import render_to_string
from django.utils.html import strip_tags

from .models import EnvoiSynthese

logger = logging.getLogger(__name__)

PIECES_TAILLE_MAX = 15 * 1024 * 1024        # au-delà, les messageries refusent souvent le message
ENVOIS_MAX = 300                            # garde-fou par clôture


def _piece(fichier, nom_affiche):
    """(nom, contenu, type) d'un fichier enregistré, ou None s'il est introuvable."""
    if not fichier:
        return None
    try:
        with fichier.open("rb") as f:
            contenu = f.read()
    except (OSError, ValueError):
        logger.warning("Pièce jointe introuvable : %s", fichier.name)
        return None
    extension = Path(fichier.name).suffix.lower()
    return (f"{nom_affiche}{extension}", contenu, mimetypes.guess_type(fichier.name)[0] or "application/octet-stream")


def _nom(personne):
    return " ".join(x for x in (personne.prenom, personne.nom) if x) or "Membre MEAL Afrique"


def envoyer_synthese(debat, personnes, *, url_debat, envoye_par=None, message="", cosignataires=(), joindre_document_debat=False):
    """
    Envoie la synthèse à chaque membre de « personnes ». Renvoie (nombre envoyés, liste des échecs [(nom, raison)]).
    Ne lève pas d'erreur : un envoi raté n'empêche pas les suivants.
    """
    pieces = [p for p in (
        _piece(debat.synthese_document, f"Synthese-debat-{debat.numero}"),
        _piece(debat.document, f"Document-debat-{debat.numero}") if joindre_document_debat else None,
    ) if p]
    if sum(len(p[1]) for p in pieces) > PIECES_TAILLE_MAX:
        pieces = [p for p in pieces if p[0].startswith("Synthese")]          # on garde au moins la synthèse

    expediteur = getattr(settings, "DEFAULT_FROM_EMAIL", None)
    sujet = f"Synthèse du débat N°{debat.numero} · {debat.titre}".replace("\n", " ").replace("\r", " ")[:180]
    cosignataires = set(cosignataires)
    envoyes, echecs, traces = 0, [], []

    connexion = get_connection()               # une seule connexion SMTP pour tout le lot
    try:
        connexion.open()
    except Exception:                          # le serveur de messagerie ne répond pas : on trace et on s'arrête
        logger.exception("Serveur d'e-mail injoignable")
        for p in personnes[:ENVOIS_MAX]:
            echecs.append((_nom(p), "serveur d'e-mail injoignable"))
            traces.append(EnvoiSynthese(debat=debat, personnel=p, email=(p.mail or "")[:254], statut=EnvoiSynthese.STATUT_ECHEC,
                                        erreur="serveur injoignable", envoye_par=envoye_par))
        EnvoiSynthese.objects.bulk_create(traces)
        return 0, echecs

    try:
        for p in personnes[:ENVOIS_MAX]:
            adresse = (p.mail or "").strip()
            try:
                validate_email(adresse)
            except Exception:
                echecs.append((_nom(p), "adresse e-mail absente ou invalide"))
                traces.append(EnvoiSynthese(debat=debat, personnel=p, email=adresse[:254], statut=EnvoiSynthese.STATUT_ECHEC,
                                            erreur="adresse invalide", envoye_par=envoye_par))
                continue
            contexte = {
                "debat": debat, "nom": _nom(p), "prenom": p.prenom or _nom(p), "url_debat": url_debat,
                "message": message, "cosignataire": p.pk in cosignataires, "pieces": [x[0] for x in pieces],
            }
            html = render_to_string("webpages/emails/synthese_debat.html", contexte)
            texte = render_to_string("webpages/emails/synthese_debat.txt", contexte)
            mail = EmailMultiAlternatives(sujet, texte, expediteur, [adresse], connection=connexion)
            mail.attach_alternative(html, "text/html")
            for nom, contenu, type_mime in pieces:
                mail.attach(nom, contenu, type_mime)
            try:
                mail.send()
            except Exception as exc:
                logger.warning("Synthèse non envoyée à %s : %s", adresse, exc)
                echecs.append((_nom(p), "refusé par le serveur d'e-mail"))
                traces.append(EnvoiSynthese(debat=debat, personnel=p, email=adresse, statut=EnvoiSynthese.STATUT_ECHEC,
                                            erreur=strip_tags(str(exc))[:250], envoye_par=envoye_par))
            else:
                envoyes += 1
                traces.append(EnvoiSynthese(debat=debat, personnel=p, email=adresse, envoye_par=envoye_par))
    finally:
        connexion.close()
        EnvoiSynthese.objects.bulk_create(traces)
    return envoyes, echecs
