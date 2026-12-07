# =====================================================================
#  MEAL Afrique — views.py sécurisé
#
#  Les noms des vues, des gabarits et des clés de contexte ne changent pas : urls.py et les templates restent valables.
#  Repères dans le code : « ← corrigé » (faille ou bogue réparé) et « ← ajout » (protection nouvelle).
#
#  Protections communes (définies dans la section « OUTILS DE SÉCURITÉ ») :
#    - admin_requis / admin_requis_api : pages et API d'administration réservées à l'équipe connectée ;
#    - membre_requis / membre_requis_api : espace membre réservé à la personne connectée par code (OTP),
#      qui ne peut lire ou modifier QUE son propre profil ;
#    - _limite() : nombre d'essais limité (codes, inscriptions, envois d'e-mails) ;
#    - codes à 6 chiffres tirés avec « secrets » (et non « random », prévisible) ;
#    - fichiers envoyés vérifiés (taille, extension, vraie image) ;
#    - aucun détail d'erreur technique renvoyé au navigateur : il part dans les journaux (logger).
# =====================================================================
import hashlib
import json
import logging
import re
import secrets
import string
import uuid
from datetime import timedelta
from functools import wraps
from pathlib import Path

import pycountry
from cities_light.models import City
from cities_light.models import City as CitiesLightCity
from cities_light.models import Country as CitiesLightCountry
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.models import User
from django.contrib.auth.views import redirect_to_login
from django.core.cache import cache
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied, ValidationError
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.mail import send_mail as django_send_mail          # ← corrigé : la vue « send_mail » plus bas masquait la fonction d'envoi
from django.core.validators import URLValidator, validate_email
from django.db import IntegrityError, models, transaction
from collections import defaultdict

from django.db.models import Avg, Case, Count, F, IntegerField, Max, Prefetch, Q, Sum, Value, When
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from django.utils.dateparse import parse_date
from django.utils import translation
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_GET, require_http_methods, require_POST
from django_countries import countries
from django_countries.fields import Country as DjCountry               # alias : ne masque pas le modèle Country de cities_light

from .models import *                                                  # noqa: F401,F403 (inchangé : vos modèles)
from .models import (Actualite, CoSignature, Contributeur, Debat, DisponibilityType, EnvoiSynthese, DomaineExpertise, InterventionDebat, OtpPersonnel,
                     OutilsMeal, Personnel, PersonnelDisponibilityType, PersonnelDomaine, PersonnelOutilMeal,
                     PersonnelSecteurIntervention, ProfilMeal, ProfilPersonnel, Rubrique, SecteurIntervention,
                     Sous_Rubrique, ZoneINterventionPersonnel)
from .services import enregistrer_actualite
from .images import avatar_url                                         # ← ajout : portraits des membres
from .synthese import envoyer_synthese                                 # ← ajout : e-mails de synthèse
from django.db.models.functions import Length
from .tasks import send_expert_registration_email, send_otp_email_task

import datetime                                                        # gardé : utilisé sous la forme datetime.datetime / datetime.time

logger = logging.getLogger(__name__)


# =====================================================================
#  OUTILS DE SÉCURITÉ (← ajout)
# =====================================================================
OTP_DUREE_MIN = 5                    # validité d'un code membre (minutes)
OTP_ESSAIS_MAX = 5                   # erreurs permises avant d'annuler le code
OTP_DELAI_RENVOI = 60                # secondes entre deux envois de code (= compte à rebours du gabarit)
OTP_ENVOIS_PAR_HEURE = 5             # codes envoyés au maximum par personne et par heure
ADMIN_OTP_DUREE_MIN = 10
ADMIN_SOUVENIR_JOURS = 14            # « Se souvenir de moi » : connexion admin gardée 14 jours sur l'appareil
SESSION_MEMBRE_DUREE = 8 * 3600      # une connexion membre dure 8 heures
PHOTO_TAILLE_MAX = 5 * 1024 * 1024   # 5 Mo
FICHIER_TAILLE_MAX = 10 * 1024 * 1024
IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp"}
IMAGE_TAILLE_MAX = 10 * 1024 * 1024  # image d'un débat
TEL_MOTIF = re.compile(r"^\+?[0-9 ().-]{6,24}$")


def _ip(request):
    """Adresse du visiteur. Derrière Nginx, configurez-le pour remplir REMOTE_ADDR (voir SECURITE_MEAL_AFRIQUE.md)."""
    return request.META.get("REMOTE_ADDR", "") or "inconnue"


def _empreinte(texte):
    """Identifiant court et sans caractère spécial, pour les clés du cache (jamais l'e-mail en clair)."""
    return hashlib.sha256(str(texte).strip().lower().encode("utf-8")).hexdigest()[:32]


def _limite(cle, maximum, fenetre):
    """Compte un essai. Renvoie True si la limite est dépassée sur la fenêtre (en secondes)."""
    cle = "meal-limite:" + cle
    if cache.add(cle, 1, fenetre):
        return False
    try:
        return cache.incr(cle) > maximum
    except ValueError:                                                 # la clé vient d'expirer
        cache.set(cle, 1, fenetre)
        return False


def _effacer_limite(cle):
    cache.delete("meal-limite:" + cle)


def _code_otp():
    return f"{secrets.randbelow(1_000_000):06d}"


def _empreinte_code(code):
    """Code administrateur jamais gardé en clair dans la session."""
    return salted_hmac("meal-afrique-otp-admin", str(code)).hexdigest()


def _trop(message="Trop de tentatives. Réessayez dans quelques minutes."):
    return JsonResponse({"error": message, "message": message}, status=429)


def _vrai(valeur):
    return valeur in (True, 1, "1", "true", "True", "on", "oui", "yes")


def _entier(valeur):
    try:
        return int(str(valeur).strip())
    except (TypeError, ValueError):
        return None


def _retour_sur(request, defaut="/"):
    """Revenir à la page précédente uniquement si elle est sur notre site (évite la redirection vers un site piégé)."""
    ref = request.META.get("HTTP_REFERER", "")
    if ref and url_has_allowed_host_and_scheme(ref, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
        return ref
    return defaut


def _image_invalide(fichier, taille_max=PHOTO_TAILLE_MAX):
    """Renvoie un message d'erreur, ou None si le fichier est bien une image acceptable."""
    if not fichier:
        return None
    if fichier.size > taille_max:
        return f"L'image dépasse {taille_max // (1024 * 1024)} Mo."
    if Path(fichier.name or "").suffix.lower() not in IMAGE_EXTENSIONS or not (fichier.content_type or "").startswith("image/"):
        return "Formats acceptés : JPG, PNG ou WebP."
    try:
        from PIL import Image                                          # Pillow (déjà requis par les ImageField)
        Image.open(fichier).verify()                                   # refuse un faux fichier renommé en .jpg
    except ImportError:
        pass
    except Exception:
        return "Ce fichier n'est pas une image valide."
    finally:
        try:
            fichier.seek(0)
        except Exception:
            pass
    return None


# ← ajout : document de synthèse (PDF, Word, OpenDocument, PowerPoint)
DOCUMENT_TAILLE_MAX = 10 * 1024 * 1024
DOCUMENT_SIGNATURES = {".pdf": (b"%PDF",), ".docx": (b"PK\x03\x04",), ".pptx": (b"PK\x03\x04",), ".odt": (b"PK\x03\x04",),
                       ".doc": (b"\xd0\xcf\x11\xe0",)}


def _document_invalide(fichier):
    """Message d'erreur, ou None si le fichier est un document accepté (extension ET contenu vérifiés)."""
    if not fichier:
        return None
    if fichier.size > DOCUMENT_TAILLE_MAX:
        return f"Le document dépasse {DOCUMENT_TAILLE_MAX // (1024 * 1024)} Mo."
    extension = Path(fichier.name or "").suffix.lower()
    if extension not in DOCUMENT_SIGNATURES:
        return "Formats acceptés : PDF, Word (.docx, .doc), OpenDocument (.odt) ou PowerPoint (.pptx)."
    fichier.seek(0)
    debut = fichier.read(8)
    fichier.seek(0)
    if not debut.startswith(DOCUMENT_SIGNATURES[extension]):
        return "Ce fichier ne correspond pas à son extension."             # ex. : un .exe renommé en .pdf
    return None


def _nom_membre(p):
    return " ".join(x for x in (p.prenom, p.nom) if x) or "Membre MEAL Afrique"


def _initiales(p):
    lettres = [x.strip()[:1] for x in (p.prenom, p.nom) if x and x.strip()]
    return ("".join(lettres)[:2] or "M").upper()


def _portrait(p):
    """Photo du membre en petit carré, seulement s'il a donné son consentement ; sinon "" (initiales affichées)."""
    return avatar_url(p.photo) if p and p.consentement and p.photo else ""


def _est_admin(user):
    return bool(user.is_authenticated and user.is_active and (user.is_staff or user.is_superuser))


def admin_requis(vue):
    """Page d'administration : connexion obligatoire, puis compte de l'équipe (is_staff ou superutilisateur)."""
    @wraps(vue)
    def enveloppe(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return redirect_to_login(request.get_full_path())          # vers settings.LOGIN_URL
        if not _est_admin(request.user):
            raise PermissionDenied
        return vue(request, *args, **kwargs)
    return enveloppe


def admin_requis_api(vue):
    """Même règle pour les appels JavaScript : réponse JSON 401 / 403 au lieu d'une redirection."""
    @wraps(vue)
    def enveloppe(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return JsonResponse({"error": "Connexion requise."}, status=401)
        if not _est_admin(request.user):
            return JsonResponse({"error": "Accès réservé à l'équipe MEAL Afrique."}, status=403)
        return vue(request, *args, **kwargs)
    return enveloppe


def superadmin_requis(vue):
    """← ajout : réservé aux super administrateurs (is_superuser), par ex. associer des membres aux débats."""
    @wraps(vue)
    def enveloppe(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return redirect_to_login(request.get_full_path())
        if not (request.user.is_active and request.user.is_superuser):
            raise PermissionDenied
        return vue(request, *args, **kwargs)
    return enveloppe


def superadmin_requis_api(vue):
    @wraps(vue)
    def enveloppe(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return JsonResponse({"error": "Connexion requise."}, status=401)
        if not (request.user.is_active and request.user.is_superuser):
            return JsonResponse({"error": "Réservé au super administrateur."}, status=403)
        return vue(request, *args, **kwargs)
    return enveloppe


def _associer_contributeur(debat_obj, personne):
    """← ajout : tout membre qui intervient devient contributeur du débat (table de liaison Contributeur)."""
    if personne is not None:
        Contributeur.objects.get_or_create(debat=debat_obj, personnel=personne,
                                           defaults={"role": Contributeur.ROLE_INTERVENANT})


def _membre(request):
    """La personne connectée par code (OTP), ou None."""
    code = request.session.get("personnel_code")
    if not code:
        return None
    personne = Personnel.objects.filter(code=code).first()
    if personne is None:
        request.session.pop("personnel_code", None)
    return personne


def membre_requis(vue):
    @wraps(vue)
    def enveloppe(request, *args, **kwargs):
        personne = _membre(request)
        if personne is None:
            return redirect("check_email_page")
        request.personnel = personne
        return vue(request, *args, **kwargs)
    return enveloppe


def membre_requis_api(vue):
    @wraps(vue)
    def enveloppe(request, *args, **kwargs):
        personne = _membre(request)
        if personne is None:
            return JsonResponse({"error": "Session expirée. Reconnectez-vous avec votre code."}, status=401)
        request.personnel = personne
        return vue(request, *args, **kwargs)
    return enveloppe


def _ouvrir_session_membre(request, personne):
    """Connexion membre : nouvel identifiant de session (contre le vol de session), durée limitée."""
    request.session.cycle_key()
    request.session["personnel_code"] = personne.code
    request.session.set_expiry(SESSION_MEMBRE_DUREE)


def _lire_donnees(request):
    """Corps JSON ou formulaire. Les champs répétés (cases à cocher) restent des listes."""
    if (request.content_type or "").startswith("application/json"):
        try:
            data = json.loads(request.body or b"{}")
        except (ValueError, UnicodeDecodeError):
            return None
        return data if isinstance(data, dict) else None
    return {k: (v if len(v) > 1 else v[0]) for k, v in request.POST.lists()}   # ← corrigé : .dict() ne gardait que la dernière case cochée


def _envoyer_code_membre(personne):
    """Crée un nouveau code, annule les anciens, l'envoie par la file Celery. Renvoie False si l'envoi est impossible."""
    code = _code_otp()
    with transaction.atomic():
        OtpPersonnel.objects.filter(personnel=personne, is_used=False).update(is_used=True)
        OtpPersonnel.objects.create(personnel=personne, code=code, expires_at=timezone.now() + timedelta(minutes=OTP_DUREE_MIN))
    _effacer_limite(f"otp-essais:{personne.pk}")
    try:
        send_otp_email_task.delay(personne.mail, getattr(personne, "nom", None) or "Utilisateur", code)
    except Exception:
        logger.exception("Envoi du code OTP impossible (file Celery / Redis)")
        return False
    return True


# =====================================================================
#  PAGES PUBLIQUES
# =====================================================================
# ---------------------------------------------------------------------
#  PAGE D'ACCUEIL (← corrigé : la page ne recevait aucune donnée ; tout y était écrit en dur)
# ---------------------------------------------------------------------
# Noms utilisés par la carte de l'Afrique du gabarit (ils doivent être identiques aux siens)
CARTE_NOMS = {
    'DZ': 'Algérie', 'EG': 'Égypte', 'LY': 'Libye', 'MA': 'Maroc', 'MR': 'Mauritanie', 'EH': 'Sahara occidental', 'TN': 'Tunisie',
    'BJ': 'Bénin', 'BF': 'Burkina Faso', 'CV': 'Cap-Vert', 'CI': 'Côte d’Ivoire', 'GM': 'Gambie', 'GH': 'Ghana', 'GN': 'Guinée',
    'GW': 'Guinée-Bissau', 'LR': 'Libéria', 'ML': 'Mali', 'NE': 'Niger', 'NG': 'Nigeria', 'SN': 'Sénégal', 'SL': 'Sierra Leone',
    'TG': 'Togo', 'CM': 'Cameroun', 'CF': 'Centrafrique', 'CG': 'Congo', 'CD': 'RD Congo', 'GA': 'Gabon', 'GQ': 'Guinée équatoriale',
    'ST': 'Sao Tomé-et-Príncipe', 'TD': 'Tchad', 'BI': 'Burundi', 'KM': 'Comores', 'DJ': 'Djibouti', 'ER': 'Érythrée', 'ET': 'Éthiopie',
    'KE': 'Kenya', 'MG': 'Madagascar', 'MU': 'Maurice', 'UG': 'Ouganda', 'RW': 'Rwanda', 'SC': 'Seychelles', 'SO': 'Somalie',
    'SD': 'Soudan', 'SS': 'Soudan du Sud', 'TZ': 'Tanzanie', 'ZA': 'Afrique du Sud', 'AO': 'Angola', 'BW': 'Botswana', 'SZ': 'Eswatini',
    'LS': 'Lesotho', 'MW': 'Malawi', 'MZ': 'Mozambique', 'NA': 'Namibie', 'ZM': 'Zambie', 'ZW': 'Zimbabwe',
}
_NOMS_VERS_CODE = {}


def _code_pays(valeur):
    """« CM », « Cameroun » ou « Cameroon » → « CM » (les anciennes fiches contiennent parfois le nom)."""
    texte = str(valeur or '').strip()
    if not texte:
        return None
    if len(texte) == 2 and texte.upper() in dict(countries):
        return texte.upper()
    if not _NOMS_VERS_CODE:
        for langue in ('fr', 'en'):
            with translation.override(langue):
                for code, nom in countries:
                    _NOMS_VERS_CODE[str(nom).lower()] = code
        for code, nom in CARTE_NOMS.items():
            _NOMS_VERS_CODE[nom.lower()] = code
    return _NOMS_VERS_CODE.get(texte.lower())


def _url_fichier(fichier):
    try:
        return fichier.url if fichier else ''
    except ValueError:
        return ''


def _cloturer_echus():
    """← ajout : un débat dont la date de clôture est passée devient « clos » (aussi fait chaque nuit par la commande cloturer_debats)."""
    Debat.objects.filter(statut=Debat.STATUT_OUVERT, date_cloture__lt=timezone.localdate()).update(
        statut=Debat.STATUT_CLOS, updated_at=timezone.now())


def _assurer_slug(obj):
    """Les fiches créées avant l'ajout des slugs n'en ont pas : on le crée au passage (adresse de la page)."""
    if not obj.slug:
        obj.save(update_fields=['slug'])
    return obj


def _nom_pays(code):
    code = _code_pays(code)
    return (CARTE_NOMS.get(code) or str(countries.name(code))) if code else ''


INTERVENTIONS_PUBLIEES = Q(interventions__statut=InterventionDebat.STATUT_PUBLIEE)


def _top(modele, champ, n=8):
    lignes = (modele.objects.filter(personnel__cartographie_is_valid=True).exclude(**{champ + '__isnull': True})
              .values(champ).annotate(n=Count('personnel', distinct=True)).order_by('-n', champ)[:n])
    return [{'nom': l[champ], 'n': l['n']} for l in lignes]


def _stats_accueil():
    """Chiffres agrégés et anonymes de la communauté (rien de personnel ne sort de cette fonction)."""
    tous = Personnel.objects.all()
    valides = Personnel.objects.filter(cartographie_is_valid=True)
    total, nb_valides = tous.count(), valides.count()
    africains = {c for codes in AFRICA_REGIONS.values() for c in codes}

    residence = defaultdict(int)
    for valeur in valides.values_list('country', flat=True):
        code = _code_pays(valeur)
        if code:
            residence[code] += 1
    zones = defaultdict(set)
    for valeur, pid in (ZoneINterventionPersonnel.objects.filter(personnel__cartographie_is_valid=True)
                        .values_list('country', 'personnel_id')):
        code = _code_pays(valeur)
        if code:
            zones[code].add(pid)

    pays = []
    for code in sorted(set(residence) | set(zones)):
        region = get_africa_region(code)
        pays.append({'code': code, 'nom': CARTE_NOMS.get(code) or str(countries.name(code)),
                     'region': region if region != 'Autres zones' else 'Hors Afrique',
                     'membres': residence.get(code, 0), 'zones': len(zones.get(code, ()))})

    annees = valides.aggregate(somme=Sum('years_expertise'), moyenne=Avg('years_expertise'))
    genre = valides.aggregate(femmes=Count('id', filter=Q(sexe='F')), hommes=Count('id', filter=Q(sexe='H')))
    genre_tous = tous.aggregate(femmes=Count('id', filter=Q(sexe='F')), hommes=Count('id', filter=Q(sexe='H')))
    for g in (genre, genre_tous):
        t = g['femmes'] + g['hommes']
        g['pct_f'] = round(100 * g['femmes'] / t) if t else 0
        g['pct_h'] = 100 - g['pct_f'] if t else 0
    langues = valides.aggregate(
        francophones=Count('id', filter=Q(is_speeck_french=True)),
        anglophones=Count('id', filter=Q(is_speeck_english=True)),
        bilingues=Count('id', filter=Q(is_speeck_french=True, is_speeck_english=True)))
    niveaux = [{'nom': l['level_expertise'], 'n': l['n']} for l in
               valides.exclude(level_expertise__isnull=True).exclude(level_expertise='')
               .values('level_expertise').annotate(n=Count('id')).order_by('-n')[:4]]
    afrique_ok = [c for c, n in residence.items() if n and c in africains]

    return {
        'total_membres': total,
        'experts_valides': nb_valides,
        'pct_valides': round(100 * nb_valides / total) if total else 0,
        'pays_total': len([c for c, n in residence.items() if n]),
        'pays_afrique': len(afrique_ok),
        'regions_n': len({get_africa_region(c) for c in afrique_ok}),
        'annees_cumulees': annees['somme'] or 0,
        'annees_moy': round(annees['moyenne'] or 0, 1),
        'pays': pays,
        'genre': genre,
        'genre_tous': genre_tous,
        'langues': langues,
        'niveaux': niveaux,
        'top': {
            'domaines': _top(PersonnelDomaine, 'domaine__intitule'),
            'outils': _top(PersonnelOutilMeal, 'outil_meal__intitule'),
            'secteurs': _top(PersonnelSecteurIntervention, 'secteur_intervention__intitule'),
            'dispos': _top(PersonnelDisponibilityType, 'type_disponibilite__intitule'),
        },
        'maj': timezone.now().isoformat(),
    }


def _contributeurs(debats, par_debat=8):
    """
    ← ajout : visages de chaque débat, lus dans la table de liaison Contributeur.
    Ordre : co-signataires, puis l'ordre choisi par le super administrateur, puis l'arrivée.
    Ajoute à chaque débat : .visages, .nb_visages, .visages_en_plus.
    """
    ids = [d.pk for d in debats]
    if not ids:
        return
    signes = set(CoSignature.objects.filter(debat_id__in=ids).values_list('debat_id', 'personnel_id'))
    par = defaultdict(list)
    for c in (Contributeur.objects.filter(debat_id__in=ids)
              .select_related('personnel').only('debat_id', 'role', 'ordre', 'ajoute_le', 'personnel__id', 'personnel__nom',
                                                'personnel__prenom', 'personnel__photo', 'personnel__consentement',
                                                'personnel__token', 'personnel__country')
              .order_by('ordre', 'ajoute_le')):
        par[c.debat_id].append(c)
    for d in debats:
        liens = sorted(par.get(d.pk, []), key=lambda c: (-((d.pk, c.personnel_id) in signes), c.ordre, c.ajoute_le))
        d.visages = [{'nom': _nom_membre(c.personnel), 'initiales': _initiales(c.personnel), 'photo': _portrait(c.personnel),
                      'cosigne': (d.pk, c.personnel_id) in signes, 'pays': _nom_pays(c.personnel.country),
                      'token': c.personnel.token, 'role': c.get_role_display()} for c in liens[:par_debat]]
        d.nb_visages = len(liens)
        d.visages_en_plus = max(len(liens) - par_debat, 0)


def _voix_des_debats(n=16):
    """← ajout : les membres les plus engagés dans les débats publics (nombre de débats, co-signatures)."""
    lignes = (Contributeur.objects.filter(debat__is_public=True).values('personnel_id')
              .annotate(nb=Count('debat', distinct=True)).order_by('-nb')[:n])
    nb = {l['personnel_id']: l['nb'] for l in lignes}
    signes = dict(CoSignature.objects.filter(personnel_id__in=nb, debat__is_public=True).values('personnel_id')
                  .annotate(n=Count('id')).values_list('personnel_id', 'n'))
    personnes = Personnel.objects.select_related('current_profil').in_bulk(list(nb))
    return [{'nom': _nom_membre(p), 'initiales': _initiales(p), 'photo': _portrait(p), 'pays': _nom_pays(p.country),
             'profil': str(p.current_profil) if p.current_profil_id else (p.fonction or ''), 'token': p.token,
             'nb': nb[pid], 'signes': signes.get(pid, 0)}
            for pid in nb for p in [personnes.get(pid)] if p]


def index(request):
    _cloturer_echus()
    aujourd_hui = timezone.localdate()
    contributions_publiques = Prefetch(
        'contributions', queryset=Actualite.objects.filter(is_public=True).order_by('-date', '-id'), to_attr='contribs')
    publics = (Debat.objects.filter(is_public=True).select_related('rubrique')
               .annotate(nb_interventions=Count('interventions', filter=INTERVENTIONS_PUBLIEES, distinct=True),
                         nb_contributions=Count('contributions', filter=Q(contributions__is_public=True), distinct=True),
                         # ← ajout : répartition des positions, pour la mini-balance des cartes
                         nb_pour=Count('interventions', distinct=True, filter=INTERVENTIONS_PUBLIEES & Q(interventions__position=InterventionDebat.POSITION_A)),
                         nb_contre=Count('interventions', distinct=True, filter=INTERVENTIONS_PUBLIEES & Q(interventions__position=InterventionDebat.POSITION_B)),
                         nb_nuance=Count('interventions', distinct=True, filter=INTERVENTIONS_PUBLIEES & Q(interventions__position=InterventionDebat.POSITION_NUANCE))))
    ouverts_d_abord = Case(When(statut=Debat.STATUT_OUVERT, then=Value(0)), default=Value(1), output_field=IntegerField())

    debats = list(publics.prefetch_related(contributions_publiques).order_by(ouverts_d_abord, '-date_creation', '-id')[:12])
    debat_une = next((d for d in debats if d.statut == Debat.STATUT_OUVERT), debats[0] if debats else None)
    echeance = (publics.filter(statut=Debat.STATUT_OUVERT, date_cloture__gte=aujourd_hui)
                .order_by('date_cloture', 'id').first())
    actualites = list(Actualite.objects.filter(is_public=True).select_related('rubrique', 'sous_rubrique')
                      .order_by(F('date').desc(nulls_last=True), '-id')[:12])
    for obj in debats + actualites:
        _assurer_slug(obj)
    _contributeurs(debats)                                              # ← ajout : visages des participants
    if echeance:
        _assurer_slug(echeance)

    for d in debats:                                                   # ← ajout : données des cartes du carrousel
        total = (d.nb_pour + d.nb_contre + d.nb_nuance) or 0
        d.pct_pour = round(100 * d.nb_pour / total) if total else 0
        d.pct_contre = round(100 * d.nb_contre / total) if total else 0
        d.pct_nuance = (100 - d.pct_pour - d.pct_contre) if total else 0
        d.jours_restants = (max((d.date_cloture - aujourd_hui).days, 0)
                            if d.statut == Debat.STATUT_OUVERT and d.date_cloture else None)
        duree = (d.date_cloture - d.date_creation).days if d.date_cloture and d.date_creation else 0
        d.avancement = min(100, max(0, round(100 * (aujourd_hui - d.date_creation).days / duree))) if duree > 0 else None

    une = None
    if debat_une:
        une = {'jours_restants': None, 'pct': None}
        if debat_une.date_cloture and debat_une.statut == Debat.STATUT_OUVERT:
            une['jours_restants'] = max((debat_une.date_cloture - aujourd_hui).days, 0)
            duree = (debat_une.date_cloture - debat_une.date_creation).days if debat_une.date_creation else 0
            if duree > 0:
                une['pct'] = min(100, max(0, round(100 * (aujourd_hui - debat_une.date_creation).days / duree)))

    # Fil d'actualités du haut de page : débats ouverts, dernier débat clos, dernières actualités
    # Fil du haut de page : débats ouverts, dernier débat clos, dernières actualités (chaque élément mène à sa page)
    fil = [{'tag': f'DÉBAT N°{d.numero}', 'fr': f'{d.titre} : le débat est ouvert.', 'en': f'{d.titre}: the debate is open.',
            'url': d.get_absolute_url()} for d in debats if d.statut == Debat.STATUT_OUVERT][:3]
    dernier_clos = next((d for d in debats if d.statut == Debat.STATUT_CLOS), None)
    if dernier_clos:
        fil.append({'tag': f'DÉBAT N°{dernier_clos.numero}', 'fr': f'{dernier_clos.titre} : débat clos.',
                    'en': f'{dernier_clos.titre}: debate closed.', 'url': dernier_clos.get_absolute_url()})
    fil += [{'tag': (str(a.rubrique) if a.rubrique else 'Actualité').upper(), 'fr': a.intitule or '', 'en': a.intitule or '',
             'url': reverse('acticle-detail', kwargs={'slug': a.slug})} for a in actualites[:4] if a.intitule]

    rubriques_actu = []
    for a in actualites:
        if a.rubrique and a.rubrique not in rubriques_actu:
            rubriques_actu.append(a.rubrique)

    context = {
        'debat_une': debat_une,
        'une': une,
        'debats': debats,
        'echeance': echeance,
        'actualites': actualites,
        'depeches': actualites[:4],
        'rubriques_actu': rubriques_actu,
        'fil': fil,
        'voix': _voix_des_debats(),                                    # ← ajout : carrousel « Les voix des débats »
        'stats': cache.get_or_set('meal-accueil-stats', _stats_accueil, 600),   # recalculé au plus toutes les 10 minutes
        'membre': _membre(request),
        'est_admin': _est_admin(request.user),
    }
    return render(request, 'webpages/index.html', context)


def MealAfrique(request):
    if request.session.get('personnel_code'):
        return redirect('Information-members')

    personnel = Personnel.objects.count()
    country_counts = Personnel.objects.values('country').annotate(total=Count('id')).order_by('country')
    country_data = {
        country['country']: {'total': country['total'], 'name': country['country']}
        for country in country_counts
    }
    total_countries = Personnel.objects.values('country').distinct().count()

    context = {
        'personnel': personnel,
        'country_data': country_data,
        'members': Personnel.objects.all(),   # ⚠ page publique : le gabarit ne doit afficher ni e-mail ni téléphone (voir le guide)
        'total_countries': total_countries,
        'countries': countries,
    }
    return render(request, 'webpages/inscription.html', context)


def CountMembers(request):
    return JsonResponse({'personnel': Personnel.objects.count()})


# =====================================================================
#  CONNEXION DES MEMBRES PAR CODE (OTP)
# =====================================================================
def check_email_ajax(request):
    """Étape 1 : l'e-mail est-il inscrit ? Si oui, un code est envoyé.
    ← corrigé : plus de @csrf_exempt (le JavaScript doit envoyer l'en-tête X-CSRFToken, voir le guide),
      code tiré avec secrets, nombre de demandes limité, aucun détail technique renvoyé."""
    if request.method != "POST":
        return JsonResponse({"exists": False, "error": "Méthode non autorisée"}, status=405)

    data = _lire_donnees(request)
    if data is None:
        return JsonResponse({"exists": False, "error": "Données invalides"}, status=400)
    email = str(data.get("email", "")).strip()
    if not email:
        return JsonResponse({"exists": False, "error": "Email vide"}, status=400)
    try:
        validate_email(email)
    except DjangoValidationError:
        return JsonResponse({"exists": False, "error": "Adresse e-mail invalide"}, status=400)

    # ← ajout : 10 vérifications par adresse IP et 5 par e-mail, sur 15 minutes
    if _limite(f"check-ip:{_ip(request)}", 10, 900) or _limite(f"check-mail:{_empreinte(email)}", 5, 900):
        return JsonResponse({"exists": False, "error": "Trop de demandes. Réessayez dans 15 minutes."}, status=429)

    personne = Personnel.objects.filter(mail__iexact=email).first()
    if not personne:
        return JsonResponse({"exists": False, "error": "Aucun personnel trouvé avec cet email"}, status=404)

    request.session['otp_email'] = personne.mail

    # ← ajout : un seul envoi par minute et 5 par heure (contre le bombardement de la boîte mail)
    if not cache.add(f"meal-otp-renvoi:{personne.pk}", 1, OTP_DELAI_RENVOI):
        return JsonResponse({"exists": True, "message": "Un code vient déjà de vous être envoyé. Vérifiez votre boîte mail."})
    if _limite(f"otp-envois:{personne.pk}", OTP_ENVOIS_PAR_HEURE, 3600):
        return JsonResponse({"exists": False, "error": "Trop de codes demandés. Réessayez dans une heure."}, status=429)

    if not _envoyer_code_membre(personne):
        return JsonResponse({"exists": False, "error": "Le service d'envoi est momentanément indisponible."}, status=503)
    return JsonResponse({"exists": True, "message": "Requête traitée. Le code sera envoyé sous peu."})


def register_expert(request):
    """Inscription d'un expert.
    ← corrigé (faille grave) : avec l'e-mail d'un membre existant, n'importe qui écrasait son profil et sa photo,
      puis voyait sa carte d'adhésion. Une adresse déjà inscrite est maintenant refusée."""
    if request.method != "POST":
        return JsonResponse({"status": "error", "message": "Méthode non autorisée"}, status=405)

    if _limite(f"inscription-ip:{_ip(request)}", 5, 3600):           # ← ajout : 5 inscriptions par heure et par adresse IP
        return JsonResponse({"status": "error", "message": "Trop d'inscriptions depuis cette connexion. Réessayez plus tard."}, status=429)

    fullname = (request.POST.get('fullname') or '').strip()[:128]          # Personnel.nom : 128 caractères
    whatsapp = (request.POST.get('whatsapp') or '').strip()
    email = (request.POST.get('email') or '').strip()
    country = (request.POST.get('country') or '').strip().upper()
    gender = (request.POST.get('gender') or '').strip()
    photo = request.FILES.get('photo')
    nationalite = (request.POST.get('nationalite') or '').strip()[:100]

    # --- vérifications --- (← ajout)
    if not email:
        return JsonResponse({"status": "error", "message": "L'email est requis"}, status=400)
    try:
        validate_email(email)
    except DjangoValidationError:
        return JsonResponse({"status": "error", "message": "Adresse e-mail invalide."}, status=400)
    if len(email) > 128:                                              # Personnel.mail : 128 caractères
        return JsonResponse({"status": "error", "message": "Adresse e-mail trop longue."}, status=400)
    if not fullname:
        return JsonResponse({"status": "error", "message": "Le nom complet est requis."}, status=400)
    if country not in dict(countries):
        return JsonResponse({"status": "error", "message": "Pays inconnu."}, status=400)
    if gender and gender not in ("H", "F"):
        return JsonResponse({"status": "error", "message": "Sexe invalide."}, status=400)
    if whatsapp and not TEL_MOTIF.match(whatsapp):
        return JsonResponse({"status": "error", "message": "Numéro WhatsApp invalide."}, status=400)
    erreur_photo = _image_invalide(photo)
    if erreur_photo:
        return JsonResponse({"status": "error", "message": erreur_photo}, status=400)

    if (User.objects.filter(Q(username__iexact=email) | Q(email__iexact=email)).exists()
            or Personnel.objects.filter(mail__iexact=email).exists()):
        return JsonResponse({"status": "error", "message": "Cette adresse e-mail est déjà inscrite. "
                             "Connectez-vous avec le code reçu par e-mail."}, status=409)

    random_part = ''.join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(8))   # ← corrigé : secrets
    code = f"MEAL-AF-{country}-{random_part}"

    try:
        with transaction.atomic():
            expert = User.objects.create_user(username=email, email=email, first_name=fullname[:150])   # sans mot de passe : inutilisable
            Personnel.objects.create(
                bd_user=expert,
                tel=whatsapp,
                country=country,
                pays=str(countries.name(country)),                    # ← ajout : champ obligatoire du modèle, rempli avec le nom du pays
                sexe=gender,
                mail=email,
                photo=photo,
                nom=fullname,
                nationalite=nationalite,
                code=code,
                parcours_meal=(request.POST.get('parcours_meal') or '').strip()[:2000],
                fonction=(request.POST.get('skill') or '').strip()[:255],
                date_enregistrement=timezone.localdate(),             # ← corrigé : le champ est une date (DateField)
            )
            expert_info = {'fullname': fullname, 'country': country, 'whatsapp': whatsapp, 'email': email}
            transaction.on_commit(lambda: send_expert_registration_email.delay(expert_info))   # e-mail seulement si tout est enregistré
    except IntegrityError:
        return JsonResponse({"status": "error", "message": "Cette adresse e-mail est déjà inscrite."}, status=409)
    except Exception:
        logger.exception("Inscription expert impossible")             # ← corrigé : le détail reste dans les journaux
        return JsonResponse({"status": "error", "message": "Inscription impossible pour le moment. Réessayez."}, status=500)

    request.session.cycle_key()
    request.session['identification_user'] = expert.id
    return JsonResponse({"status": "success"})


@membre_requis
def Information_members(request):
    return render(request, 'webpages/infos-member.html', {'personnel': request.personnel})


def check_email_page(request):
    if _membre(request):
        return redirect('Information-members')
    return render(request, 'webpages/check_email_page.html')


@membre_requis
def Cartographie(request):
    personnel = request.personnel

    user_profil_ids = list(ProfilPersonnel.objects.filter(personnel=personnel).values_list('profil_id', flat=True))
    user_domaine_ids = list(PersonnelDomaine.objects.filter(personnel=personnel).values_list('domaine_id', flat=True))
    user_secteur_ids = list(PersonnelSecteurIntervention.objects.filter(personnel=personnel).values_list('secteur_intervention_id', flat=True))
    user_outil_ids = list(PersonnelOutilMeal.objects.filter(personnel=personnel).values_list('outil_meal_id', flat=True))
    user_disponibilite_ids = list(PersonnelDisponibilityType.objects.filter(personnel=personnel).values_list('type_disponibilite_id', flat=True))
    user_profil_experiences = {
        str(p.profil_id): p.year_experience
        for p in ProfilPersonnel.objects.filter(personnel=personnel)
        if p.year_experience is not None
    }

    context = {
        'countries': CitiesLightCountry.objects.all().order_by('name'),
        'personnel': personnel,
        'domaine_expertise': DomaineExpertise.objects.all(),
        'profils': ProfilMeal.objects.all(),
        'secteurs': SecteurIntervention.objects.all(),
        'outils': OutilsMeal.objects.all(),
        'types_disponibilite': DisponibilityType.objects.all(),
        'user_profil_ids': user_profil_ids,
        'user_domaine_ids': user_domaine_ids,
        'user_secteur_ids': user_secteur_ids,
        'user_outil_ids': user_outil_ids,
        'user_disponibilite_ids': user_disponibilite_ids,
        'user_profil_experiences_json': json.dumps(user_profil_experiences),
    }
    return render(request, 'webpages/cartographie.html', context)


@require_GET
def get_cities_by_country(request):
    """Villes d'un pays (id, nom ou code ISO)."""
    country_val = (request.GET.get('country') or '').strip()[:80]
    if not country_val:
        return JsonResponse({'cities': []})
    try:
        if country_val.isdigit():
            cities = City.objects.filter(country_id=int(country_val))
        else:
            cities = City.objects.filter(country__name__iexact=country_val)
            if not cities.exists():
                cities = City.objects.filter(Q(country__code2__iexact=country_val) | Q(country__code3__iexact=country_val))
        cities_list = list(cities.order_by('name').values('id', 'name')[:5000])
    except Exception:
        logger.exception("Recherche des villes impossible")
        cities_list = []
    return JsonResponse({'cities': cities_list})


@membre_requis
def EditProfil(request):
    # ← corrigé : sans session, Personnel.objects.get(code=None) provoquait une erreur 500
    return render(request, 'webpages/edit-profil.html', {'personnel': request.personnel, 'countries': countries})


@membre_requis
def Updateprofil(request):
    """← corrigé (faille grave) : l'identifiant « personnel » venait du formulaire, donc n'importe quel membre
    pouvait modifier le profil d'un autre en changeant un chiffre. Seul le profil de la personne connectée est modifié."""
    retour = _retour_sur(request)
    if request.method != 'POST':
        return redirect(retour)

    instance_personnel = request.personnel
    id_envoye = request.POST.get('personnel')
    if id_envoye and str(id_envoye) != str(instance_personnel.pk):
        logger.warning("Tentative de modification du profil %s par le membre %s", id_envoye, instance_personnel.pk)
        messages.error(request, "Vous ne pouvez modifier que votre propre profil.")
        return redirect(retour)

    nom = (request.POST.get('fullname') or '').strip()[:128]
    nationalite = (request.POST.get('nationalite') or '').strip()[:100]
    country = (request.POST.get('country') or '').strip().upper()
    tel = (request.POST.get('whatsapp') or '').strip()
    mail = (request.POST.get('email') or '').strip()
    photo = request.FILES.get('photo')

    erreurs = []
    if not nom:
        erreurs.append("Le nom est obligatoire.")
    if country and country not in dict(countries):
        erreurs.append("Pays inconnu.")
    if tel and not TEL_MOTIF.match(tel):
        erreurs.append("Numéro WhatsApp invalide.")
    if mail:
        try:
            validate_email(mail)
        except DjangoValidationError:
            erreurs.append("Adresse e-mail invalide.")
        else:
            if len(mail) > 128:
                erreurs.append("Adresse e-mail trop longue.")
            if Personnel.objects.filter(mail__iexact=mail).exclude(pk=instance_personnel.pk).exists():
                erreurs.append("Cette adresse e-mail est déjà utilisée par un autre membre.")
    erreur_photo = _image_invalide(photo)
    if erreur_photo:
        erreurs.append(erreur_photo)
    if erreurs:
        for e in erreurs:
            messages.error(request, e)
        return redirect(retour)

    instance_personnel.nom = nom
    instance_personnel.nationalite = nationalite
    if country:
        instance_personnel.country = country                           # ← corrigé : toujours le code ISO (carte et pages par pays)
        instance_personnel.pays = str(countries.name(country))        # nom lisible
    instance_personnel.parcours_meal = (request.POST.get('parcours_meal') or '').strip()[:2000]
    instance_personnel.fonction = (request.POST.get('skill') or '').strip()[:255]
    instance_personnel.tel = tel
    if mail:
        instance_personnel.mail = mail
    if photo:
        instance_personnel.photo = photo
    try:
        instance_personnel.save()
    except Exception:
        logger.exception("Mise à jour du profil %s impossible", instance_personnel.pk)
        messages.error(request, "Une erreur s'est produite. Réessayez.")   # ← corrigé : plus de détail technique affiché
        return redirect(retour)

    messages.success(request, "Votre profil a été mis à jour avec succès.")
    return redirect(retour)


def myCard(request):
    user_id = request.session.get('identification_user')
    personnel = Personnel.objects.filter(bd_user=user_id).first() if user_id else _membre(request)
    if personnel is None:
        return redirect('check_email_page')                            # ← corrigé : au lieu de « donnee obselete »
    return render(request, 'webpages/carte-adhesion.html', {'personnel': personnel})


def count_male_and_female(request):
    data = Personnel.objects.aggregate(
        male=Count('id', filter=Q(sexe='H')),
        female=Count('id', filter=Q(sexe='F')),
    )
    return JsonResponse(data)


def group_member_by_country(request):
    personnel = Personnel.objects.filter(country__isnull=False).values('country').annotate(total=Count('id'))
    results = {}
    for data in personnel:
        alpha2 = str(data['country'] or '').lower()
        try:
            country_info = pycountry.countries.get(alpha_2=alpha2.upper())
        except (KeyError, LookupError):
            country_info = None
        if country_info:
            results[country_info.numeric.zfill(3)] = {
                'total': data['total'],
                'flag_code': alpha2,
                'name': country_info.name,
            }
    return JsonResponse(results)


def memberscountry(request, country):
    country_upper = str(country or '').upper()
    if not re.fullmatch(r"[A-Z]{2}", country_upper):                 # ← ajout : seulement un code pays à 2 lettres
        return redirect('/')
    try:
        country_obj = pycountry.countries.get(alpha_2=country_upper)
    except (KeyError, LookupError):
        country_obj = None
    country_name = country_obj.name if country_obj else country_upper

    country_members = Personnel.objects.filter(country=country_upper)
    context = {
        'members_count': country_members.count(),
        'member': country_members,   # ⚠ page publique : le gabarit ne doit afficher ni e-mail ni téléphone
        'pays_code': country_upper,
        'pays_nom': country_name,
        'country_members_female': country_members.filter(sexe="F").count(),
        'country_members_male': country_members.filter(sexe="H").count(),
    }
    return render(request, 'webpages/details-country.html', context)


@membre_requis
def ProfilExpert(request):
    expert = request.personnel
    if not expert.cartographie_is_valid:
        return Cartographie(request)                                   # ← corrigé : la cartographie recevait un contexte incomplet
    context = {'expert': expert, 'xs_extra': construire_xs_extra(expert),
               'debats_cosignes': _debats_cosignes(expert)}                  # ← ajout
    return render(request, 'webpages/profil_expert.html', context)


def _debats_cosignes(personne):
    debats = list(Debat.objects.filter(cosignatures__personnel=personne, is_public=True).order_by('-date_creation'))
    for d in debats:
        _assurer_slug(d)
    return debats


def construire_xs_extra(expert):
    """Retourne {} tant qu'il n'y a rien à afficher : aucune section n'apparaît."""
    extra = {}
    zones = []
    for z in ZoneINterventionPersonnel.objects.filter(personnel=expert):
        pays = (z.country or '').strip()
        if len(pays) == 2:
            pays = str(countries.name(pays.upper()) or pays)
        if pays and pays not in zones:
            zones.append(pays)
    if zones:
        extra['zones'] = zones
    return extra


AFRICA_REGIONS = {
    'Afrique de l\'Ouest': ['BJ', 'BF', 'CV', 'CI', 'GM', 'GH', 'GN', 'GW', 'LR', 'ML', 'MR', 'NE', 'NG', 'SN', 'SL', 'TG', 'SH'],
    'Afrique Centrale': ['AO', 'CM', 'CF', 'TD', 'CG', 'CD', 'GQ', 'GA', 'ST'],
    'Afrique de l\'Est': ['BI', 'KM', 'DJ', 'ER', 'ET', 'KE', 'MG', 'MW', 'MU', 'YT', 'MZ', 'RE', 'RW', 'SC', 'SO', 'SS', 'TZ', 'UG', 'ZM', 'ZW'],
    'Afrique du Nord': ['DZ', 'EG', 'LY', 'MA', 'SD', 'TN', 'EH'],
    'Afrique Australe': ['BW', 'SZ', 'LS', 'NA', 'ZA'],
}
REGION_COURT = {'Afrique du Nord': 'Nord', 'Afrique de l\'Ouest': 'Ouest', 'Afrique Centrale': 'Centre',
                'Afrique de l\'Est': 'Est', 'Afrique Australe': 'Sud'}
REGION_ORDRE = list(REGION_COURT)


def get_africa_region(code):
    for region, codes in AFRICA_REGIONS.items():
        if code in codes:
            return region
    return 'Autres zones'


@membre_requis
def zone_intervention(request):
    personnel = request.personnel

    if request.method == 'POST':
        codes_valides = {c for codes in AFRICA_REGIONS.values() for c in codes}
        selected_pays = []
        for c in request.POST.getlist('pays')[:80]:
            c = c.strip().upper()
            if c in codes_valides and c not in selected_pays:
                selected_pays.append(c)
        with transaction.atomic():
            ZoneINterventionPersonnel.objects.filter(personnel=personnel).delete()
            ZoneINterventionPersonnel.objects.bulk_create(
                [ZoneINterventionPersonnel(country=code_iso, personnel=personnel) for code_iso in selected_pays]
            )
        messages.success(request, "Vos zones d'intervention ont été enregistrées avec succès.")
        return redirect('profil-expert')

    selected_codes = [str(c).strip().upper() for c in
                      ZoneINterventionPersonnel.objects.filter(personnel=personnel).values_list('country', flat=True) if c]
    countries_data = []
    for code, name in countries:
        region_name = get_africa_region(code)
        if region_name != 'Autres zones':
            countries_data.append({
                'code': code,
                'nom': str(name),
                'court': REGION_COURT[region_name],
                'flag': DjCountry(code=code).flag,
                'region': region_name,
            })
    countries_data.sort(key=lambda x: (REGION_ORDRE.index(x['region']), x['nom']))

    return render(request, 'webpages/zone_intervention.html',
                  {'personnel': personnel, 'countries': countries_data, 'selected': selected_codes})


@require_POST
@membre_requis_api
def secure_create_or_update_personnel(request):
    """Enregistre la cartographie du membre connecté.
    ← corrigé (faille grave) : la personne visée était choisie par l'« email » envoyé dans la requête.
      N'importe qui pouvait donc réécrire le profil de n'importe quel membre, ou créer de faux profils.
      Désormais : uniquement le membre connecté, jamais de création ici, e-mail non modifiable par cette voie."""
    if _limite(f"carto:{request.personnel.pk}", 30, 600):
        return _trop()

    post_data = _lire_donnees(request)
    if post_data is None:
        return JsonResponse({'error': "Données invalides."}, status=400)
    personnel = request.personnel

    def get_as_list(*keys):
        for key in keys:
            val = post_data.get(key)
            if val is not None:
                if isinstance(val, list):
                    return [str(v).strip() for v in val if str(v).strip()][:200]
                if isinstance(val, str) and val.strip():
                    return [v.strip() for v in val.split(',') if v.strip()][:200]
                return [val]
        return []

    has_profils = 'profils' in post_data or 'profils[]' in post_data
    has_domaines = 'domaines' in post_data or 'domaines[]' in post_data
    has_secteurs = 'secteurs' in post_data or 'secteurs[]' in post_data
    has_outils = 'outils' in post_data or 'outils[]' in post_data
    has_dispo = 'dispo' in post_data or 'dispo[]' in post_data

    profils_ids = get_as_list('profils', 'profils[]', 'profil', 'profil_ids')
    domaines_ids = get_as_list('domaines', 'domaines[]', 'domaine', 'domaine_ids')
    secteurs_ids = get_as_list('secteurs', 'secteurs[]', 'secteur', 'secteur_intervention')
    outils_ids = get_as_list('outils', 'outils[]', 'outil', 'outils_meal')
    disponibilites_ids = get_as_list('dispo', 'dispo[]', 'disponibilites', 'disponibilité')

    profils_experiences = {}
    if isinstance(post_data.get('profils_experiences'), dict):
        profils_experiences = post_data['profils_experiences']
    else:
        for key, value in post_data.items():
            if str(key).startswith('experience_'):
                profils_experiences[str(key).split('_', 1)[1]] = value

    # --- validations ---
    linkedin_url = (post_data.get('linkedin') or post_data.get('profil_linkedin') or '').strip()
    if linkedin_url:
        try:
            URLValidator(schemes=['https', 'http'])(linkedin_url)
        except DjangoValidationError:
            return JsonResponse({'errors': {'linkedin': "L'URL du profil LinkedIn est invalide."}}, status=400)

    pays_input = post_data.get('pays') or post_data.get('country')
    resolved_pays = None
    resolved_code = None                                              # ← ajout : code ISO à 2 lettres
    country_longitude = country_latitude = None
    if pays_input is not None:
        resolved_pays = str(pays_input).strip()[:100]
        try:
            if str(pays_input).isdigit():
                pays_obj = CitiesLightCountry.objects.get(id=int(pays_input))
            else:
                pays_obj = CitiesLightCountry.objects.get(name__iexact=resolved_pays)
            resolved_pays, resolved_code = pays_obj.name, (pays_obj.code2 or '').upper() or None
        except (CitiesLightCountry.DoesNotExist, CitiesLightCountry.MultipleObjectsReturned):
            if len(resolved_pays) == 2 and resolved_pays.upper() in dict(countries):
                resolved_code = resolved_pays.upper()
                resolved_pays = str(countries.name(resolved_code))

    ville_input = post_data.get('ville')
    if ville_input is not None:
        try:
            city_obj = CitiesLightCity.objects.filter(name__iexact=str(ville_input).strip()[:100]).first()
            if city_obj:
                if city_obj.longitude is not None:
                    country_longitude = int(round(float(city_obj.longitude)))
                if city_obj.latitude is not None:
                    country_latitude = int(round(float(city_obj.latitude)))
        except Exception:
            logger.warning("Géolocalisation de la ville impossible", exc_info=True)

    update_fields = {}
    if 'nomComplet' in post_data or 'nom' in post_data:
        update_fields['nom'] = str(post_data.get('nomComplet', '') or post_data.get('nom', '')).strip()[:128]
    if 'prenom' in post_data:
        update_fields['prenom'] = str(post_data.get('prenom', '')).strip()[:128]
    if 'telephone' in post_data or 'tel' in post_data:
        tel = str(post_data.get('telephone', '') or post_data.get('tel', '')).strip()
        if tel and not TEL_MOTIF.match(tel):
            return JsonResponse({'errors': {'telephone': "Numéro de téléphone invalide."}}, status=400)
        update_fields['tel'] = tel[:128]
    if resolved_pays is not None:
        update_fields['pays'] = resolved_pays
        if resolved_code:
            # ← corrigé : « country » recevait le NOM du pays (« Cameroon ») alors que la carte des membres
            #   et les pages par pays attendent le code « CM » : le membre disparaissait de la carte.
            update_fields['country'] = resolved_code
    if ville_input is not None:
        update_fields['ville'] = str(ville_input).strip()[:255]
        lat_val = _entier(post_data.get('lattitude') or post_data.get('latitude'))
        lon_val = _entier(post_data.get('longitude'))
        if country_latitude is not None:
            update_fields['lattitude'] = country_latitude
        elif lat_val is not None and -90 <= lat_val <= 90:            # ← corrigé : les latitudes négatives étaient refusées
            update_fields['lattitude'] = lat_val
        if country_longitude is not None:
            update_fields['longitude'] = country_longitude
        elif lon_val is not None and -180 <= lon_val <= 180:
            update_fields['longitude'] = lon_val
    if 'sexe' in post_data and str(post_data.get('sexe')).strip() in ('H', 'F'):
        update_fields['sexe'] = str(post_data.get('sexe')).strip()
    if linkedin_url:
        update_fields['profil_linkedin'] = linkedin_url[:255]
    if 'typeOrg' in post_data or 'organization_type' in post_data:
        update_fields['organization_type'] = str(post_data.get('typeOrg', '') or post_data.get('organization_type', '')).strip()[:255]
    if 'fonctionOrg' in post_data or 'fonction_organization' in post_data:
        update_fields['fonction_organization'] = str(post_data.get('fonctionOrg', '') or post_data.get('fonction_organization', '')).strip()[:255]
    if 'bio' in post_data:
        update_fields['bio'] = str(post_data.get('bio', '')).strip()[:5000]
    if 'consentement' in post_data:
        update_fields['consentement'] = _vrai(post_data.get('consentement'))   # ← corrigé : bool("false") valait True
    update_fields['cartographie_is_valid'] = True

    curr_prof = _entier(post_data.get('profil_actuel') or post_data.get('current_profil'))
    if curr_prof is not None:                                          # ← corrigé : identifiant vérifié en base
        update_fields['current_profil_id'] = curr_prof if ProfilMeal.objects.filter(pk=curr_prof).exists() else None
    annees_exp = post_data.get('annees_profil_actuel') or post_data.get('years_expertise')
    if annees_exp is not None:
        n = _entier(annees_exp)
        update_fields['years_expertise'] = n if n is not None and 0 <= n <= 70 else None
    if 'niveau_expertise' in post_data or 'level_expertise' in post_data:
        update_fields['level_expertise'] = str(post_data.get('niveau_expertise', '') or post_data.get('level_expertise', '')).strip()[:255]
    if 'is_speeck_french' in post_data:
        update_fields['is_speeck_french'] = _vrai(post_data.get('is_speeck_french'))
    if 'is_speeck_english' in post_data:
        update_fields['is_speeck_english'] = _vrai(post_data.get('is_speeck_english'))
    if 'langues_autres' in post_data or 'langues_autres[]' in post_data or 'other_language' in post_data:
        autres_list = get_as_list('langues_autres', 'langues_autres[]')
        if post_data.get('other_language'):
            autres_list.append(str(post_data.get('other_language')).strip())
        update_fields['other_language'] = ", ".join(sorted(set(filter(None, autres_list))))[:255]

    update_fields = {k: v for k, v in update_fields.items() if (v != "" and v is not None) or isinstance(v, bool)}

    def verify_existence(model_class, ids_list):
        int_ids = [i for i in (_entier(x) for x in ids_list) if i is not None]
        return list(model_class.objects.filter(id__in=int_ids).values_list('id', flat=True)) if int_ids else []

    verified_profils_ids = verify_existence(ProfilMeal, profils_ids)
    verified_domaines_ids = verify_existence(DomaineExpertise, domaines_ids)
    verified_secteurs_ids = verify_existence(SecteurIntervention, secteurs_ids)
    verified_outils_ids = verify_existence(OutilsMeal, outils_ids)
    verified_dispo_ids = verify_existence(DisponibilityType, disponibilites_ids)

    try:
        with transaction.atomic():
            for key, value in update_fields.items():
                setattr(personnel, key, value)
            personnel.save()

            if has_profils:
                old_experiences = {i.profil_id: i.year_experience for i in ProfilPersonnel.objects.filter(personnel=personnel)}
                ProfilPersonnel.objects.filter(personnel=personnel).delete()
                profil_objects = []
                for p_id in verified_profils_ids:
                    exp_val = profils_experiences.get(str(p_id)) if isinstance(profils_experiences, dict) else None
                    exp_int = _entier(exp_val)
                    if exp_int is None or not 0 <= exp_int <= 70:
                        exp_int = old_experiences.get(p_id)
                    profil_objects.append(ProfilPersonnel(personnel=personnel, profil_id=p_id, year_experience=exp_int))
                ProfilPersonnel.objects.bulk_create(profil_objects)
            if has_domaines:
                PersonnelDomaine.objects.filter(personnel=personnel).delete()
                PersonnelDomaine.objects.bulk_create([PersonnelDomaine(personnel=personnel, domaine_id=d) for d in verified_domaines_ids])
            if has_secteurs:
                PersonnelSecteurIntervention.objects.filter(personnel=personnel).delete()
                PersonnelSecteurIntervention.objects.bulk_create(
                    [PersonnelSecteurIntervention(personnel=personnel, secteur_intervention_id=s) for s in verified_secteurs_ids])
            if has_outils:
                PersonnelOutilMeal.objects.filter(personnel=personnel).delete()
                PersonnelOutilMeal.objects.bulk_create([PersonnelOutilMeal(personnel=personnel, outil_meal_id=o) for o in verified_outils_ids])
            if has_dispo:
                PersonnelDisponibilityType.objects.filter(personnel=personnel).delete()
                PersonnelDisponibilityType.objects.bulk_create(
                    [PersonnelDisponibilityType(personnel=personnel, type_disponibilite_id=t) for t in verified_dispo_ids])
    except Exception:
        logger.exception("Enregistrement de la cartographie du membre %s impossible", personnel.pk)
        return JsonResponse({'error': "Une erreur interne est survenue. Réessayez."}, status=500)

    return JsonResponse({'success': True, 'message': "Enregistrement effectué avec succès (Mise à jour)."}, status=200)


# =====================================================================
#  CONNEXION DE L'ÉQUIPE (ADMINISTRATEURS) PAR CODE
# =====================================================================
def _cible_admin(request, suivant):
    """Page où aller après la connexion : celle demandée si elle est sur notre site, sinon le tableau de bord."""
    if suivant and url_has_allowed_host_and_scheme(suivant, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
        return suivant
    return reverse('dashboard')


def authentification(request):
    if _est_admin(request.user):                                       # ← ajout : déjà connecté → directement au tableau de bord
        return redirect(_cible_admin(request, request.GET.get('next')))
    return render(request, 'webpages/login.html')


@require_POST
def VerificationEmailUser(request):
    """Étape 1 admin : envoie un code si l'adresse est celle d'un administrateur.
    ← corrigé : réponse identique que l'adresse soit admin ou non (on ne révèle plus qui est administrateur),
      code tiré avec secrets et gardé seulement sous forme d'empreinte dans la session, envois limités."""
    data = _lire_donnees(request) or {}
    email = str(data.get('email', '')).strip()
    if not email:
        return JsonResponse({'error': "L'adresse e-mail est requise."}, status=400)
    if _limite(f"admin-mail-ip:{_ip(request)}", 5, 900) or _limite(f"admin-mail:{_empreinte(email)}", 3, 900):
        return _trop()

    reponse = JsonResponse({'sent': True, 'message': "Si cette adresse a un accès administrateur, un code vient de lui être envoyé."})

    user = (User.objects.filter(is_superuser=True, is_active=True, email__iexact=email).first()
            or User.objects.filter(is_superuser=True, is_active=True, username__iexact=email).first())
    for cle in ('verification_code', 'code_expires_at', 'verification_email', 'admin_user_id', 'verification_essais'):
        request.session.pop(cle, None)
    if not user or not user.email:
        logger.warning("Demande de code admin pour une adresse non autorisée depuis %s", _ip(request))
        return reponse

    code = _code_otp()
    request.session['verification_code'] = _empreinte_code(code)
    request.session['code_expires_at'] = (timezone.now() + timedelta(minutes=ADMIN_OTP_DUREE_MIN)).timestamp()
    request.session['verification_email'] = email
    request.session['admin_user_id'] = user.id
    request.session['verification_essais'] = 0
    try:
        django_send_mail(
            'Votre code de vérification administrateur - ADMIN',
            f'Bonjour,\n\nVotre code de vérification est : {code}.\nIl est valide pendant {ADMIN_OTP_DUREE_MIN} minutes.\n'
            f"Si vous n'avez rien demandé, ignorez ce message.\n\nMEAL AFRIQUE",
            None,
            [user.email],
            fail_silently=False,
        )
    except Exception:
        logger.exception("Envoi du code administrateur impossible")
        return JsonResponse({'error': "L'envoi de l'e-mail a échoué. Réessayez plus tard."}, status=503)
    return reponse


def _verifier_code_admin(request, code_saisi):
    """Contrôle commun du code admin. Renvoie (ok, message, statut)."""
    session_code = request.session.get('verification_code')
    expires_at = request.session.get('code_expires_at')
    if not session_code or not expires_at:
        return False, "Aucune session de vérification active. Veuillez demander un nouveau code.", 400
    if timezone.now().timestamp() > expires_at:
        for cle in ('verification_code', 'code_expires_at'):
            request.session.pop(cle, None)
        return False, "Ce code a expiré. Demandez-en un nouveau.", 410
    essais = request.session.get('verification_essais', 0) + 1
    request.session['verification_essais'] = essais
    if not constant_time_compare(_empreinte_code(code_saisi), session_code):
        if essais >= OTP_ESSAIS_MAX:                                   # ← ajout : 5 erreurs → le code est annulé
            for cle in ('verification_code', 'code_expires_at', 'verification_essais'):
                request.session.pop(cle, None)
            return False, "Trop d'erreurs : ce code est annulé. Demandez-en un nouveau.", 429
        return False, f"Code incorrect. Il vous reste {OTP_ESSAIS_MAX - essais} essai(s).", 400
    return True, "", 200


@require_POST
def VerifyCodeUser(request):
    """Étape 2 admin : vérifie le code et connecte l'administrateur.
    ← corrigé : « login » n'était pas importé (la connexion admin plantait), nombre d'essais limité."""
    if _limite(f"admin-code-ip:{_ip(request)}", 20, 900):
        return _trop()
    data = _lire_donnees(request) or {}
    code_saisi = str(data.get('code', '')).strip()

    ok, message, statut = _verifier_code_admin(request, code_saisi)
    if not ok:
        logger.warning("Code admin refusé (%s) pour %s depuis %s", statut, request.session.get('verification_email', '?'), _ip(request))
        return JsonResponse({'error': message}, status=statut)

    user_id = request.session.get('admin_user_id')
    user = User.objects.filter(id=user_id, is_superuser=True, is_active=True).first()
    for cle in ('verification_code', 'code_expires_at', 'verification_email', 'admin_user_id', 'verification_essais'):
        request.session.pop(cle, None)
    if user is None:
        return JsonResponse({'error': "Utilisateur introuvable."}, status=404)
    login(request, user)                                               # change aussi l'identifiant de session
    # ← ajout : « Se souvenir de moi » → 14 jours ; sinon la connexion se ferme avec le navigateur
    request.session.set_expiry(ADMIN_SOUVENIR_JOURS * 86400 if _vrai(data.get('remember')) else 0)
    logger.warning("Connexion admin réussie : %s depuis %s", user.username, _ip(request))   # niveau WARNING : gardé dans securite.log
    return JsonResponse({'ok': True, 'redirect': _cible_admin(request, str(data.get('next') or ''))}, status=200)


def ValiderCodeView(request):
    """← corrigé : renvoyait JsonResponse({'success: user_code'}) (un ensemble, pas un dictionnaire) → erreur 500."""
    if request.method == 'POST':
        if _limite(f"admin-code-ip:{_ip(request)}", 20, 900):
            return render(request, 'erreur.html', {'message': "Trop de tentatives. Réessayez dans 15 minutes."}, status=429)
        ok, message, statut = _verifier_code_admin(request, str(request.POST.get('code', '')).strip())
        if not ok:
            return render(request, 'erreur.html', {'message': message}, status=statut)
        for cle in ('verification_code', 'code_expires_at', 'verification_essais'):
            request.session.pop(cle, None)
        return JsonResponse({'success': True})
    return render(request, 'webpages/login.html')


@admin_requis                                                          # ← ajout : le tableau de bord admin était ouvert à tous
def dashboard(request):
    _cloturer_echus()
    actualites = list(Actualite.objects.select_related("rubrique", "sous_rubrique").order_by(F("date").desc(nulls_last=True), "-id"))
    rubriques = Rubrique.objects.prefetch_related("sous_rubrique_set").all()
    debats = list(Debat.objects.select_related("rubrique")
                  .annotate(nb_interventions=Count("interventions", filter=INTERVENTIONS_PUBLIEES, distinct=True),
                            nb_cosignataires=Count("cosignatures", distinct=True))
                  .order_by(Case(When(statut=Debat.STATUT_OUVERT, then=Value(0)), default=Value(1), output_field=IntegerField()), "-id"))
    for obj in debats + actualites:
        _assurer_slug(obj)
    _contributeurs(debats)                                              # ← ajout : visages des participants
    publiees = InterventionDebat.objects.filter(statut=InterventionDebat.STATUT_PUBLIEE)
    a_moderer = (InterventionDebat.objects.filter(Q(statut=InterventionDebat.STATUT_MASQUEE) | Q(signalements__gt=0))
                 .select_related("debat", "personnel", "auteur").order_by("-signalements", "-created_at"))
    il_y_a_30_jours = timezone.localdate() - timedelta(days=30)
    return render(request, "webpages/dashboard.html", {
        "actualites": actualites,
        "rubriques": rubriques,
        "debats": debats,
        "debats_ouverts_count": sum(1 for d in debats if d.statut == Debat.STATUT_OUVERT),
        "participations_count": publiees.count(),
        # ← ajout : suivi de la communauté et file de modération
        "actualites_publiques": sum(1 for a in actualites if a.is_public),
        "membres_count": Personnel.objects.count(),
        "nouveaux_membres": Personnel.objects.filter(date_enregistrement__gte=il_y_a_30_jours).count(),
        "a_moderer": list(a_moderer[:8]),
        "a_moderer_count": a_moderer.count(),
        "interventions_recentes": list(publiees.select_related("debat", "personnel", "auteur").order_by("-created_at")[:6]),
    })


def VerificationCodeUser(request):
    return render(request, 'webpages/verification-code-user.html')


def mask_email(email):
    """Masque l'email pour l'affichage (ex: j***n@example.com)."""
    if not email or '@' not in email:
        return email
    username, domain = email.split('@', 1)
    if len(username) <= 2:
        masked_user = username[0] + "*"
    else:
        masked_user = username[0] + "*" * (len(username) - 2) + username[-1]
    return f"{masked_user}@{domain}"


def verification_otp_view(request):
    """Étape 2 membre : saisie du code reçu par e-mail.
    ← corrigé : le renvoi appelait la VUE send_mail (même nom que la fonction d'envoi) → erreur 500 ;
      essais limités (5 erreurs annulent le code) ; renvoi limité à 1 par minute et 5 par heure ;
      nouvel identifiant de session à la connexion."""
    email = request.session.get('otp_email')
    if not email:
        messages.error(request, "Session expirée ou invalide. Veuillez saisir votre email.")
        return redirect('check_email_page')
    personne = Personnel.objects.filter(mail__iexact=email).first()
    if not personne:
        messages.error(request, "Utilisateur introuvable.")
        return redirect('check_email_page')

    if request.method == "POST":
        action = request.POST.get('action')

        if action == "verify":
            code_saisi = request.POST.get('otp', '').strip()
            if len(code_saisi) != 6 or not code_saisi.isdigit():
                messages.error(request, "Le code doit contenir exactement 6 chiffres.")
            elif _limite(f"otp-essais:{personne.pk}", OTP_ESSAIS_MAX, OTP_DUREE_MIN * 60) or _limite(f"otp-ip:{_ip(request)}", 30, 900):
                OtpPersonnel.objects.filter(personnel=personne, is_used=False).update(is_used=True)
                messages.error(request, "Trop d'essais : votre code est annulé. Demandez un nouveau code.")
            else:
                otp_obj = (OtpPersonnel.objects.filter(personnel=personne, is_used=False)
                           .order_by('-expires_at').first())
                if otp_obj is None or not constant_time_compare(str(otp_obj.code), code_saisi):
                    messages.error(request, "Code OTP incorrect.")
                elif timezone.now() > otp_obj.expires_at:
                    messages.error(request, "Ce code OTP a expiré. Veuillez en demander un nouveau.")
                else:
                    otp_obj.is_used = True
                    otp_obj.save(update_fields=['is_used'])
                    _effacer_limite(f"otp-essais:{personne.pk}")
                    request.session.pop('otp_email', None)
                    _ouvrir_session_membre(request, personne)
                    messages.success(request, "Authentification réussie ! Bienvenue.")
                    return redirect('/Information-members/')

        elif action == "resend":
            if not cache.add(f"meal-otp-renvoi:{personne.pk}", 1, OTP_DELAI_RENVOI):
                messages.error(request, "Patientez une minute avant de demander un nouveau code.")
            elif _limite(f"otp-envois:{personne.pk}", OTP_ENVOIS_PAR_HEURE, 3600):
                messages.error(request, "Trop de codes demandés. Réessayez dans une heure.")
            elif _envoyer_code_membre(personne):
                messages.success(request, "Un nouveau code OTP vient de vous être envoyé par e-mail.")
            else:
                messages.error(request, "Le service d'envoi est momentanément indisponible.")

    context = {'email_masque': mask_email(email), 'delai_renvoi': OTP_DELAI_RENVOI}
    return render(request, 'webpages/verification-code-user.html', context)


def deconnexion_view(request):
    logout(request)                                                    # vide toute la session
    return redirect('/Inscription-meal-afrique/')


@admin_requis                                                          # ← ajout : aperçu du modèle d'e-mail réservé à l'équipe
def send_mail(request):
    return render(request, 'webpages/emails/group_mail.html')


# =====================================================================
#  ADMINISTRATION : ACTUALITÉS, RUBRIQUES, DÉBATS
# =====================================================================
@admin_requis                                                          # ← ajout
def actualite(request):
    rubriques = Rubrique.objects.prefetch_related("sous_rubrique_set").all()
    sous_rubriques = Sous_Rubrique.objects.select_related("rubrique").all()
    actualites = Actualite.objects.select_related("rubrique", "sous_rubrique").order_by("-date", "-id")
    return render(request, "webpages/actualites/actualite-form.html",
                  {"rubriques": rubriques, "sous_rubriques": sous_rubriques, "actualites": actualites})


@require_POST                                                          # ← ajout : la déconnexion se fait par le formulaire POST de la barre admin
def logout_admin(request):
    logout(request)
    return redirect('/')


def ProfilExpertPublic(request, token):
    try:
        token = uuid.UUID(str(token))                                  # ← corrigé : un lien abîmé provoquait une erreur 500
    except ValueError:
        return render(request, 'webpages/profil-expert-public.html', {'expert': None}, status=404)
    expert = get_object_or_404(Personnel, token=token)
    return render(request, 'webpages/profil-expert-public.html',
                  {'expert': expert, 'debats_cosignes': _debats_cosignes(expert)})   # ← ajout


@admin_requis
def DebatNouveau(request):
    return debat(request)                                              # ← corrigé : la page s'affichait sans aucune donnée


@admin_requis
def AddRubrique(request):
    """← corrigé : ne renvoyait rien (erreur 500). Crée la rubrique puis revient à la page des actualités."""
    if request.method == 'POST':
        nom = (request.POST.get('nom') or '').strip()[:150]
        if nom:
            Rubrique.objects.get_or_create(nom=nom)
            messages.success(request, f"Rubrique « {nom} » ajoutée.")
        else:
            messages.error(request, "Le nom de la rubrique est obligatoire.")
    return redirect('actualite')


def _date(texte):
    try:
        return parse_date(texte) if texte else None
    except ValueError:
        return None


def _jour(valeur):
    if not valeur:
        return ""
    if isinstance(valeur, datetime.datetime):
        valeur = valeur.date()
    return valeur.isoformat()


@admin_requis                                                          # ← corrigé : la protection avait été retirée
def debat(request, pk=None):
    instance = get_object_or_404(Debat, pk=pk) if pk is not None else None

    rubriques = Rubrique.objects.prefetch_related("sous_rubrique_set").order_by("id")
    sous_rubriques = Sous_Rubrique.objects.select_related("rubrique").order_by("id")
    actualites = Actualite.objects.select_related("rubrique", "sous_rubrique", "debat").order_by("-date", "-id")
    if instance:
        actualites = actualites.exclude(debat=instance)
    contributions = (
        Actualite.objects.select_related("rubrique").filter(debat=instance).order_by("-date", "-id")
        if instance else []
    )

    dernier_numero = Debat.objects.aggregate(max_num=Max("numero"))["max_num"]
    prochain_numero = (dernier_numero or 0) + 1

    v = {
        "numero": instance.numero if instance else prochain_numero,
        "statut": instance.statut if instance else Debat.STATUT_OUVERT,
        "rubrique": instance.rubrique_id if instance else None,
        "sous_rubrique": instance.sous_rubrique_id if instance else None,
        "theme": instance.titre if instance else "",
        "description": instance.description if instance else "",
        "date_ouverture": _jour(instance.date_creation) if instance else "",
        "date_cloture": _jour(instance.date_cloture) if instance else "",
        "is_public": instance.is_public if instance else True,
        "synthese": (instance.synthese or "") if instance else "",                 # ← ajout
        "recommandations": (instance.recommandations or "") if instance else "",   # ← ajout
    }
    erreurs = {}

    if request.method == "POST":
        post = request.POST
        # ← corrigé : la synthèse se rédige désormais dans la section « Clôture » ; on ne l'efface pas si le champ est absent
        if "synthese" in post:
            v["synthese"] = (post.get("synthese") or "").strip()[:20000]
        if "recommandations" in post:
            v["recommandations"] = (post.get("recommandations") or "").strip()[:20000]
        v["numero"] = (post.get("numero") or "").strip()
        v["statut"] = (post.get("statut") or Debat.STATUT_OUVERT).strip()
        v["rubrique"] = _entier(post.get("rubrique")) if post.get("rubrique") else None
        v["sous_rubrique"] = _entier(post.get("sous_rubrique")) if post.get("sous_rubrique") else None
        v["theme"] = (post.get("theme") or "").strip()
        v["description"] = (post.get("description") or "").strip()
        v["date_ouverture"] = (post.get("date_ouverture") or "").strip()
        v["date_cloture"] = (post.get("date_cloture") or "").strip()
        v["is_public"] = post.get("is_public") == "on"

        num_val = None
        if not v["numero"]:
            erreurs["numero"] = "Le numéro du débat est obligatoire."
        else:
            num_val = _entier(v["numero"])
            if num_val is None:
                erreurs["numero"] = "Numéro invalide."
            elif num_val < 1:
                erreurs["numero"] = "Le numéro doit être supérieur ou égal à 1."
            else:
                doublon = Debat.objects.filter(numero=num_val)
                if instance:
                    doublon = doublon.exclude(pk=instance.pk)
                if doublon.exists():
                    erreurs["numero"] = f"Le numéro {num_val} est déjà utilisé par un autre débat (prochain libre : N°{prochain_numero})."

        if v["statut"] not in dict(Debat.STATUT_CHOICES):
            erreurs["general"] = "Statut inconnu."
        if not v["theme"]:
            erreurs["theme"] = "Le thème du débat est obligatoire."

        rubrique_obj = Rubrique.objects.filter(pk=v["rubrique"]).first() if v["rubrique"] else None
        sous_rubrique_obj = (Sous_Rubrique.objects.select_related("rubrique").filter(pk=v["sous_rubrique"]).first()
                             if v["sous_rubrique"] else None)
        if sous_rubrique_obj and rubrique_obj and sous_rubrique_obj.rubrique_id != rubrique_obj.pk:
            erreurs["sous_rubrique"] = "Cette sous-rubrique n'appartient pas à la rubrique choisie."
        if sous_rubrique_obj and not rubrique_obj:
            rubrique_obj = sous_rubrique_obj.rubrique
            v["rubrique"] = sous_rubrique_obj.rubrique_id

        ouverture = _date(v["date_ouverture"])
        cloture = _date(v["date_cloture"])
        if v["date_ouverture"] and ouverture is None:
            erreurs["date_ouverture"] = "Date d'ouverture invalide."
        if v["date_cloture"] and cloture is None:
            erreurs["date_cloture"] = "Date de clôture invalide."
        if ouverture and cloture and cloture < ouverture:
            erreurs["date_cloture"] = "La clôture ne peut pas précéder l'ouverture."

        nouvelle_image = request.FILES.get("image")
        erreur_image = _image_invalide(nouvelle_image, IMAGE_TAILLE_MAX)
        if erreur_image:
            erreurs["image"] = erreur_image

        if not erreurs:
            obj = instance or Debat()
            obj.numero = num_val
            obj.statut = v["statut"]
            obj.rubrique = rubrique_obj
            obj.sous_rubrique = sous_rubrique_obj
            obj.titre = v["theme"]
            obj.description = v["description"]
            obj.is_public = v["is_public"]
            obj.synthese = v["synthese"] or None
            obj.recommandations = v["recommandations"] or None
            if ouverture and _jour(obj.date_creation) != ouverture.isoformat():
                if isinstance(Debat._meta.get_field("date_creation"), models.DateTimeField):
                    obj.date_creation = timezone.make_aware(datetime.datetime.combine(ouverture, datetime.time(8, 0)))
                else:
                    obj.date_creation = ouverture
            obj.date_cloture = cloture

            # ← corrigé : le champ du modèle Debat s'appelle « photo » (le formulaire garde name="image")
            ancienne_image = obj.photo if (instance and obj.photo) else None
            if nouvelle_image:
                obj.photo = nouvelle_image
            elif post.get("supprimer_image") == "on" and obj.photo:
                obj.photo = None

            try:
                obj.full_clean()
                obj.save()
            except ValidationError as exc:
                champs = {"titre": "theme", "date_creation": "date_ouverture", "photo": "image"}
                for champ, liste in getattr(exc, "message_dict", {"general": exc.messages}).items():
                    cle = champs.get(champ, champ)
                    cle = cle if cle in ("numero", "theme", "sous_rubrique", "date_ouverture", "date_cloture", "image") else "general"
                    erreurs[cle] = (erreurs.get(cle, "") + " " + " ".join(liste)).strip()
            except IntegrityError:
                erreurs["numero"] = "Ce numéro vient d'être pris par un autre débat : choisissez-en un autre."
            else:
                if ancienne_image and ancienne_image.name and ancienne_image.name != getattr(obj.photo, "name", None):
                    ancienne_image.storage.delete(ancienne_image.name)
                messages.success(request, f"Débat N°{obj.numero} {'enregistré' if instance else 'créé'}.")
                return redirect("debat-modifier", pk=obj.pk)

    context = {
        "debat": instance,
        "v": v,
        "erreurs": erreurs,
        "dernier_numero": dernier_numero,
        "statuts": Debat.STATUT_CHOICES,
        "rubriques": rubriques,
        "sous_rubriques": sous_rubriques,
        "disponibles": actualites,
        "contributions": contributions,
        "u_gestion": reverse("dashboard"),
        "u_actu": reverse("actualite"),
        # ← ajout : toutes les interventions (publiées et masquées), pour la modération
        "interventions": (instance.interventions.select_related("personnel", "auteur").order_by("-created_at")
                          if instance else []),
        "u_public": _assurer_slug(instance).get_absolute_url() if instance else "",
        "participants": _participants(instance) if instance else [],     # ← ajout : choix des co-signataires
        "seuil_cosignature": CoSignature.SEUIL_PART,
        "envois": (instance.envois_synthese.select_related("personnel").order_by("-envoye_le")[:50] if instance else []),
        "roles_contributeur": Contributeur.ROLE_CHOICES,
        "est_superadmin": request.user.is_superuser,
        "contributeurs_lies": _contributeurs_lies(instance) if instance else [],
    }
    if instance:                                                       # ← ajout : dernier envoi de synthèse de chaque participant
        derniers = {}
        for e in instance.envois_synthese.order_by("envoye_le"):
            derniers[e.personnel_id] = e
        for p in context["participants"]:
            p["envoi"] = derniers.get(p["personnel"].pk)
            p["mail"] = p["personnel"].mail or ""
            p["photo"] = _portrait(p["personnel"])
            p["initiales"] = _initiales(p["personnel"])
    return render(request, "webpages/actualites/debat.html", context)


# ← ajout : les 3 actions de la page du débat (le gabarit les appelait, mais elles n'existaient pas → NoReverseMatch)
@require_POST
@admin_requis
def debat_rattacher(request, pk):
    debat_obj = get_object_or_404(Debat, pk=pk)
    actualite_id = _entier(request.POST.get("actualite"))
    actualite_obj = Actualite.objects.filter(pk=actualite_id).select_related("debat").first() if actualite_id else None
    if actualite_obj is None:
        messages.error(request, "Choisissez une actualité à rattacher.")
    else:
        ancien = actualite_obj.debat
        actualite_obj.debat = debat_obj
        actualite_obj.save(update_fields=["debat"])
        texte = f"« {actualite_obj.intitule or 'Sans titre'} » rattachée au débat N°{debat_obj.numero}."
        if ancien and ancien.pk != debat_obj.pk:
            texte += f" Elle a été retirée du débat N°{ancien.numero}."
        messages.success(request, texte)
    return redirect(reverse("debat-modifier", args=[debat_obj.pk]) + "#contributions")


@require_POST
@admin_requis
def debat_retirer(request, pk, actualite_pk):
    debat_obj = get_object_or_404(Debat, pk=pk)
    actualite_obj = get_object_or_404(Actualite, pk=actualite_pk, debat=debat_obj)
    actualite_obj.debat = None
    actualite_obj.save(update_fields=["debat"])
    messages.success(request, f"« {actualite_obj.intitule or 'Sans titre'} » retirée du débat N°{debat_obj.numero}.")
    return redirect(reverse("debat-modifier", args=[debat_obj.pk]) + "#contributions")


@require_POST
@admin_requis
def debat_supprimer(request, pk):
    debat_obj = get_object_or_404(Debat, pk=pk)
    numero, photo, document = debat_obj.numero, debat_obj.photo, debat_obj.document
    with transaction.atomic():
        Actualite.objects.filter(debat=debat_obj).update(debat=None)  # les actualités restent, comme l'annonce la page
        debat_obj.delete()
    for fichier in (photo, document):                                  # fichiers effacés une fois la suppression faite
        if fichier and fichier.name:
            fichier.storage.delete(fichier.name)
    logger.warning("Débat N°%s supprimé par %s", numero, request.user.username)
    messages.success(request, f"Débat N°{numero} supprimé. Ses actualités sont conservées.")
    return redirect("dashboard")


# =====================================================================
#  PAGES PUBLIQUES D'UN DÉBAT ET D'UNE ACTUALITÉ (← ajout)
# =====================================================================
RETRAIT_MINUTES = 15                       # un membre peut retirer son intervention pendant 15 minutes


def _decorer(intervention):
    """Ajoute le pays et le profil de l'auteur (affichage seulement)."""
    p = intervention.personnel
    intervention.pays_nom = _nom_pays(p.country) if p else ''
    code = _code_pays(p.country) if p else None
    intervention.drapeau = DjCountry(code=code).unicode_flag if code else ''
    intervention.profil = str(p.current_profil) if p and p.current_profil_id else ''
    intervention.equipe = intervention.personnel_id is None and intervention.auteur_id is not None
    intervention.photo_url = _portrait(p)                                 # ← ajout : portrait (si consentement)
    return intervention


def _participants(debat_obj):
    """Membres qui ont intervenu (messages publiés), avec leur part de la discussion en % du texte écrit."""
    lignes = defaultdict(lambda: {'n': 0, 'caracteres': 0})
    for pid, contenu in (debat_obj.interventions.filter(statut=InterventionDebat.STATUT_PUBLIEE, personnel__isnull=False)
                         .values_list('personnel_id', 'contenu')):
        lignes[pid]['n'] += 1
        lignes[pid]['caracteres'] += len(contenu or '')
    total = sum(l['caracteres'] for l in lignes.values()) or 1
    roles = dict(debat_obj.liens_contributeurs.values_list('personnel_id', 'role')) if debat_obj.pk else {}
    for pid in roles:                                                  # ← ajout : membres associés sans avoir écrit
        lignes[pid]
    deja = set(debat_obj.cosignatures.values_list('personnel_id', flat=True)) if debat_obj.pk else set()
    membres = Personnel.objects.in_bulk(list(lignes))
    resultat = []
    for pid, l in lignes.items():
        p = membres.get(pid)
        if p is None:
            continue
        part = round(100 * l['caracteres'] / total)
        resultat.append({'personnel': p, 'nom': ' '.join(x for x in (p.prenom, p.nom) if x) or 'Membre',
                         'pays': _nom_pays(p.country), 'n': l['n'], 'part': part,
                         'propose': part >= CoSignature.SEUIL_PART, 'cosigne': pid in deja,
                         'role': dict(Contributeur.ROLE_CHOICES).get(roles.get(pid), '')})
    return sorted(resultat, key=lambda r: (-r['part'], r['nom']))


def debat_public(request, slug):
    _cloturer_echus()
    debat_obj = Debat.objects.select_related('rubrique').filter(slug=slug).first()
    admin = _est_admin(request.user)
    if debat_obj is None or (not debat_obj.is_public and not admin):
        raise Http404("Débat introuvable")
    membre = _membre(request)
    if request.method == 'POST':
        return _debat_action(request, debat_obj, membre, admin)

    qs = debat_obj.interventions.select_related('personnel', 'personnel__current_profil', 'auteur')
    if not admin:
        qs = qs.filter(statut=InterventionDebat.STATUT_PUBLIEE)
    toutes = [_decorer(i) for i in qs.order_by('created_at', 'id')]
    reponses = defaultdict(list)
    for i in toutes:
        if i.parent_id:
            reponses[i.parent_id].append(i)
    racines = [i for i in toutes if not i.parent_id]
    for i in racines:
        i.liste_reponses = reponses.get(i.pk, [])

    publiees = [i for i in racines if i.statut == InterventionDebat.STATUT_PUBLIEE]
    comptes = {code: sum(1 for i in publiees if i.position == code) for code, _ in InterventionDebat.POSITION_CHOICES}
    total_pos = sum(comptes.values())
    repartition = [{'code': code, 'libelle': libelle, 'n': comptes[code], 'pct': round(100 * comptes[code] / total_pos) if total_pos else 0}
                   for code, libelle in InterventionDebat.POSITION_CHOICES]
    voix = {i.personnel_id for i in toutes if i.personnel_id and i.statut == InterventionDebat.STATUT_PUBLIEE}
    pays_voix = sorted({i.pays_nom for i in toutes if i.pays_nom and i.statut == InterventionDebat.STATUT_PUBLIEE})

    aujourd_hui = timezone.localdate()
    progression = None
    if debat_obj.statut == Debat.STATUT_OUVERT and debat_obj.date_cloture and debat_obj.date_creation:
        duree = (debat_obj.date_cloture - debat_obj.date_creation).days
        progression = {'jours': max((debat_obj.date_cloture - aujourd_hui).days, 0),
                       'pct': min(100, max(0, round(100 * (aujourd_hui - debat_obj.date_creation).days / duree))) if duree > 0 else None}

    contributions = list(debat_obj.contributions.filter(is_public=True).select_related('rubrique').order_by('-date', '-id'))
    for a in contributions:
        _assurer_slug(a)
    limite_retrait = timezone.now() - timedelta(minutes=RETRAIT_MINUTES)

    return render(request, 'webpages/debat-public.html', {
        'debat': debat_obj,
        'interventions': racines,
        'repartition': repartition,
        'nb_voix': len(voix),
        'pays_voix': pays_voix,
        'nb_interventions': len([i for i in toutes if i.statut == InterventionDebat.STATUT_PUBLIEE]),
        'progression': progression,
        'contributions': contributions,
        'membre': membre,
        'est_admin': admin,
        'ouvert': debat_obj.statut == Debat.STATUT_OUVERT,
        'positions': InterventionDebat.POSITION_CHOICES,
        'limite_retrait': limite_retrait,
        'signales': request.session.get('meal-signales', []),
        'v': request.session.pop('meal-brouillon', {}),
        'cosignataires': [dict(nom=' '.join(x for x in (c.personnel.prenom, c.personnel.nom) if x) or 'Membre',
                               pays=_nom_pays(c.personnel.country), token=c.personnel.token,
                               photo=_portrait(c.personnel), initiales=_initiales(c.personnel))     # ← ajout : portrait
                          for c in debat_obj.cosignatures.select_related('personnel')],
    })


def _debat_action(request, debat_obj, membre, admin):
    """Intervenir, répondre, signaler, retirer ou modérer, puis retour sur la page (jamais de double envoi)."""
    url = debat_obj.get_absolute_url()
    action = request.POST.get('action', '')

    if action == 'moderer':
        if not admin:
            raise PermissionDenied
        cible = get_object_or_404(InterventionDebat, pk=_entier(request.POST.get('intervention')), debat=debat_obj)
        _appliquer_moderation(request, cible)
        return redirect(f'{url}#i-{cible.pk}')

    if membre is None and not admin:
        messages.error(request, "Connectez-vous avec votre compte membre pour participer.")
        return redirect(url)
    qui = f"m{membre.pk}" if membre else f"u{request.user.pk}"

    if action == 'signaler':
        cible = get_object_or_404(InterventionDebat, pk=_entier(request.POST.get('intervention')), debat=debat_obj,
                                  statut=InterventionDebat.STATUT_PUBLIEE)
        deja = request.session.get('meal-signales', [])
        if cible.pk in deja or (membre and cible.personnel_id == membre.pk):
            messages.info(request, "Votre signalement est déjà enregistré.")
        elif _limite(f"signal:{qui}", 10, 3600):
            messages.error(request, "Trop de signalements. Réessayez plus tard.")
        else:
            InterventionDebat.objects.filter(pk=cible.pk).update(signalements=F('signalements') + 1)
            cible.refresh_from_db(fields=['signalements'])
            if cible.signalements >= InterventionDebat.SEUIL_SIGNALEMENTS:
                InterventionDebat.objects.filter(pk=cible.pk).update(statut=InterventionDebat.STATUT_MASQUEE,
                                                                       motif_masquage="Signalée plusieurs fois : en attente de l'équipe.")
            request.session['meal-signales'] = (deja + [cible.pk])[-200:]
            logger.warning("Intervention %s signalée (%s) par %s", cible.pk, cible.signalements, qui)
            messages.success(request, "Merci : l'équipe de modération va examiner ce message.")
        return redirect(f'{url}#i-{cible.pk}')

    if action == 'retirer':
        cible = get_object_or_404(InterventionDebat, pk=_entier(request.POST.get('intervention')), debat=debat_obj)
        if not membre or cible.personnel_id != membre.pk:
            raise PermissionDenied
        if cible.created_at < timezone.now() - timedelta(minutes=RETRAIT_MINUTES):
            messages.error(request, f"Une intervention ne peut être retirée que dans les {RETRAIT_MINUTES} minutes qui suivent.")
        else:
            cible.delete()
            messages.success(request, "Votre intervention a été retirée.")
        return redirect(f'{url}#participer')

    if action not in ('intervenir', 'repondre'):
        return redirect(url)
    if debat_obj.statut != Debat.STATUT_OUVERT:
        messages.error(request, "Ce débat est clos : il n'accepte plus d'interventions.")
        return redirect(url)

    contenu = (request.POST.get('contenu') or '').strip()
    parent = None
    position = request.POST.get('position') or InterventionDebat.POSITION_NUANCE
    if action == 'repondre':
        parent = InterventionDebat.objects.filter(pk=_entier(request.POST.get('parent')), debat=debat_obj,
                                                  parent__isnull=True, statut=InterventionDebat.STATUT_PUBLIEE).first()
        if parent is None:
            messages.error(request, "Ce message n'est plus disponible.")
            return redirect(url)
        position = InterventionDebat.POSITION_NUANCE
    erreur = None
    if position not in dict(InterventionDebat.POSITION_CHOICES):
        erreur = "Choisissez une position."
    elif len(contenu) < 20:
        erreur = "Votre message est trop court (20 caractères au minimum)."
    elif len(contenu) > 5000:
        erreur = "Votre message est trop long (5 000 caractères au maximum)."
    elif action == 'intervenir' and not admin and request.POST.get('charte') != 'on':
        erreur = "Merci d'accepter la charte du débat."
    elif _limite(f"intervention:{qui}", 8, 600):
        erreur = "Vous intervenez trop vite. Patientez quelques minutes."
    if erreur:
        messages.error(request, erreur)
        request.session['meal-brouillon'] = {'contenu': contenu, 'position': position}   # le texte tapé n'est pas perdu
        return redirect(f'{url}#{"i-" + str(parent.pk) if parent else "participer"}')

    nouvelle = InterventionDebat.objects.create(debat=debat_obj, personnel=membre, auteur=None if membre else request.user,
                                                parent=parent, position=position, contenu=contenu)
    _associer_contributeur(debat_obj, membre)                          # ← ajout
    messages.success(request, "Merci, votre réponse est publiée." if parent else "Merci, votre intervention est publiée.")
    return redirect(f'{url}#i-{nouvelle.pk}')


def _appliquer_moderation(request, cible):
    if request.POST.get('decision') == 'masquer':
        cible.statut = InterventionDebat.STATUT_MASQUEE
        cible.motif_masquage = (request.POST.get('motif') or "Masquée par l'équipe de modération.").strip()[:255]
        messages.success(request, "Intervention masquée.")
    else:
        cible.statut = InterventionDebat.STATUT_PUBLIEE
        cible.motif_masquage = ''
        cible.signalements = 0
        messages.success(request, "Intervention republiée.")
    cible.save(update_fields=['statut', 'motif_masquage', 'signalements'])
    logger.warning("Modération : intervention %s → %s par %s", cible.pk, cible.statut, request.user.username)


@require_POST
@admin_requis
def moderer_intervention(request, pk):
    """Masquer ou republier une intervention depuis l'administration du débat."""
    cible = get_object_or_404(InterventionDebat.objects.select_related('debat'), pk=pk)
    _appliquer_moderation(request, cible)
    return redirect(_retour_sur(request, reverse('debat-modifier', args=[cible.debat_id])))


@require_POST
@admin_requis
def debat_cosignataires(request, pk):
    """L'équipe choisit les co-signataires de la synthèse parmi les membres qui ont intervenu."""
    debat_obj = get_object_or_404(Debat, pk=pk)
    parts = {r['personnel'].pk: r['part'] for r in _participants(debat_obj)}
    choisis = {i for i in (_entier(x) for x in request.POST.getlist('cosignataires')) if i in parts}
    with transaction.atomic():
        debat_obj.cosignatures.exclude(personnel_id__in=choisis).delete()
        deja = set(debat_obj.cosignatures.values_list('personnel_id', flat=True))
        CoSignature.objects.bulk_create([CoSignature(debat=debat_obj, personnel_id=pid, part=parts[pid], ajoute_par=request.user)
                                         for pid in choisis - deja])
        for pid in choisis & deja:
            debat_obj.cosignatures.filter(personnel_id=pid).update(part=parts[pid])
    messages.success(request, f"{len(choisis)} co-signataire{'s' if len(choisis) > 1 else ''} enregistré{'s' if len(choisis) > 1 else ''}.")
    return redirect(reverse('debat-modifier', args=[debat_obj.pk]) + '#cosignataires')


@require_POST
@admin_requis
def debat_cloturer(request, pk):
    """
    ← ajout : clôture d'un débat en une fois, depuis sa page d'administration.
      1. co-signataires (parmi les membres qui ont intervenu) ;
      2. synthèse rédigée et/ou document de synthèse téléversé ;
      3. envoi par e-mail aux membres choisis (parmi les participants), avec les documents en pièces jointes.
    Bouton « enregistrer » : étapes 1 et 2 seulement. Bouton « envoyer » : clôture le débat (si coché) et envoie.
    """
    debat_obj = get_object_or_404(Debat, pk=pk)
    retour = reverse('debat-modifier', args=[debat_obj.pk]) + '#cloture'
    post = request.POST
    envoyer = post.get('action') == 'envoyer'

    participants = _participants(debat_obj)
    parts = {r['personnel'].pk: r['part'] for r in participants}
    choisis = {i for i in (_entier(x) for x in post.getlist('cosignataires')) if i in parts}
    destinataires = list(dict.fromkeys(i for i in (_entier(x) for x in post.getlist('destinataires')) if i in parts))  # jamais hors participants

    document = request.FILES.get('synthese_document')
    erreur = _document_invalide(document)
    if erreur:
        messages.error(request, f"Document de synthèse refusé : {erreur}")
        return redirect(retour)

    synthese = (post.get('synthese') or '').strip()[:20000]
    recommandations = (post.get('recommandations') or '').strip()[:20000]
    retirer = post.get('supprimer_synthese_document') == 'on' and not document
    a_un_document = bool(document) or (bool(debat_obj.synthese_document) and not retirer)
    if envoyer:
        if not synthese and not a_un_document:
            messages.error(request, "Rédigez la synthèse ou joignez un document avant l'envoi.")
            return redirect(retour)
        if not destinataires:
            messages.error(request, "Choisissez au moins un membre à qui envoyer la synthèse.")
            return redirect(retour)
        if _limite(f"synthese:{request.user.pk}", 5, 3600):
            messages.error(request, "Trop d'envois en une heure. Réessayez plus tard.")
            return redirect(retour)

    ancien = debat_obj.synthese_document.name if debat_obj.synthese_document else None
    with transaction.atomic():
        debat_obj.cosignatures.exclude(personnel_id__in=choisis).delete()
        deja = set(debat_obj.cosignatures.values_list('personnel_id', flat=True))
        CoSignature.objects.bulk_create([CoSignature(debat=debat_obj, personnel_id=i, part=parts[i], ajoute_par=request.user)
                                         for i in choisis - deja])
        for i in choisis & deja:
            debat_obj.cosignatures.filter(personnel_id=i).update(part=parts[i])

        debat_obj.synthese = synthese or None
        debat_obj.recommandations = recommandations or None
        champs = ['synthese', 'recommandations', 'updated_at']
        if document:
            extension = Path(document.name).suffix.lower()
            document.name = f"synthese-debat-{debat_obj.numero}-{secrets.token_hex(4)}{extension}"   # nom maîtrisé
            debat_obj.synthese_document = document
            champs.append('synthese_document')
        elif retirer:
            debat_obj.synthese_document = None
            champs.append('synthese_document')
        if envoyer and post.get('cloturer') == 'on' and debat_obj.statut != Debat.STATUT_CLOS:
            debat_obj.statut = Debat.STATUT_CLOS
            if not debat_obj.date_cloture or debat_obj.date_cloture > timezone.localdate():
                debat_obj.date_cloture = timezone.localdate()
            champs += ['statut', 'date_cloture']
        debat_obj.save(update_fields=champs)
    nouveau = debat_obj.synthese_document.name if debat_obj.synthese_document else None
    if ancien and ancien != nouveau:
        debat_obj.synthese_document.storage.delete(ancien)

    if not envoyer:
        messages.success(request, "Synthèse et co-signataires enregistrés.")
        return redirect(retour)

    _assurer_slug(debat_obj)
    personnes = list(Personnel.objects.filter(pk__in=destinataires))
    envoyes, echecs = envoyer_synthese(
        debat_obj, personnes, url_debat=request.build_absolute_uri(debat_obj.get_absolute_url()), envoye_par=request.user,
        message=(post.get('message') or '').strip()[:2000], cosignataires=choisis,
        joindre_document_debat=post.get('joindre_document_debat') == 'on')
    logger.info("Synthèse du débat %s envoyée par %s : %s envoyée(s), %s échec(s)", debat_obj.pk, request.user.pk, envoyes, len(echecs))
    if envoyes:
        messages.success(request, f"Synthèse envoyée à {envoyes} membre{'s' if envoyes > 1 else ''}.")
    if echecs:
        messages.error(request, "Non envoyée à : " + ", ".join(f"{nom} ({raison})" for nom, raison in echecs[:8])
                       + (" …" if len(echecs) > 8 else ""))
    return redirect(retour)


def _contributeurs_lies(debat_obj):
    """← ajout : membres associés au débat, pour la section « Contributeurs » de l'administration."""
    ecrivains = set(debat_obj.interventions.filter(personnel__isnull=False).values_list("personnel_id", flat=True))
    return [{"lien": c, "nom": _nom_membre(c.personnel), "initiales": _initiales(c.personnel), "photo": _portrait(c.personnel),
             "pays": _nom_pays(c.personnel.country), "a_ecrit": c.personnel_id in ecrivains}
            for c in debat_obj.liens_contributeurs.select_related("personnel")]


@require_GET
@superadmin_requis_api
def personnel_recherche(request):
    """← ajout : recherche de membres pour les associer à un débat (nom, prénom, e-mail, code). 15 résultats au plus."""
    if _limite(f"recherche-personnel:{request.user.pk}", 120, 60):
        return JsonResponse({"error": "Trop de recherches, patientez une minute."}, status=429)
    q = (request.GET.get("q") or "").strip()[:80]
    if len(q) < 2:
        return JsonResponse({"resultats": []})
    qs = Personnel.objects.filter(Q(nom__icontains=q) | Q(prenom__icontains=q) | Q(mail__icontains=q) | Q(code__iexact=q))
    debat_id = _entier(request.GET.get("debat"))
    if debat_id:
        qs = qs.exclude(contributions_debats__debat_id=debat_id)
    resultats = [{"id": p.pk, "nom": _nom_membre(p), "initiales": _initiales(p), "photo": _portrait(p),
                  "pays": _nom_pays(p.country), "detail": p.fonction or (p.mail or "")}
                 for p in qs.order_by("nom", "prenom")[:15]]
    return JsonResponse({"resultats": resultats})


@require_POST
@superadmin_requis
def debat_contributeurs(request, pk):
    """
    ← ajout : le super administrateur associe des membres à un débat (table Contributeur), change leur rôle,
    leur ordre d'affichage, ou les retire.
    """
    debat_obj = get_object_or_404(Debat, pk=pk)
    retour = reverse('debat-modifier', args=[debat_obj.pk]) + '#contributeurs'
    action = request.POST.get('action')
    roles = dict(Contributeur.ROLE_CHOICES)
    role = request.POST.get('role') if request.POST.get('role') in roles else Contributeur.ROLE_EXPERT

    if action == 'ajouter':
        ids = {i for i in (_entier(x) for x in request.POST.getlist('personnel')) if i}
        valides = list(Personnel.objects.filter(pk__in=ids).values_list('pk', flat=True)[:100])
        deja = set(debat_obj.liens_contributeurs.values_list('personnel_id', flat=True))
        Contributeur.objects.bulk_create([Contributeur(debat=debat_obj, personnel_id=i, role=role, ajoute_par=request.user)
                                          for i in valides if i not in deja], ignore_conflicts=True)
        n = len([i for i in valides if i not in deja])
        messages.success(request, f"{n} membre{'s' if n > 1 else ''} associé{'s' if n > 1 else ''} au débat." if n
                         else "Aucun nouveau membre : ils étaient déjà associés.")
    elif action == 'modifier':
        for lien in debat_obj.liens_contributeurs.all():
            r = request.POST.get(f'role_{lien.personnel_id}')
            o = _entier(request.POST.get(f'ordre_{lien.personnel_id}'))
            champs = []
            if r in roles and r != lien.role:
                lien.role = r; champs.append('role')
            if o is not None and 0 <= o <= 999 and o != lien.ordre:
                lien.ordre = o; champs.append('ordre')
            if champs:
                lien.save(update_fields=champs)
        messages.success(request, "Rôles et ordre d'affichage enregistrés.")
    elif action == 'retirer':
        pid = _entier(request.POST.get('personnel'))
        supprimes, _ = debat_obj.liens_contributeurs.filter(personnel_id=pid).delete()
        if supprimes:
            debat_obj.cosignatures.filter(personnel_id=pid).delete()   # un membre retiré ne co-signe plus
            messages.success(request, "Membre retiré du débat.")
    else:
        messages.error(request, "Action inconnue.")
    logger.info("Contributeurs du débat %s : action %s par %s", debat_obj.pk, action, request.user.pk)
    return redirect(retour)


def actualite_page(request, slug):
    actualite_obj = (Actualite.objects.select_related('rubrique', 'sous_rubrique', 'debat')
                     .filter(slug=slug).order_by('-id').first())
    if actualite_obj is None or (not actualite_obj.is_public and not _est_admin(request.user)):
        raise Http404("Actualité introuvable")
    voisines = list(Actualite.objects.filter(is_public=True, rubrique=actualite_obj.rubrique).exclude(pk=actualite_obj.pk)
                    .order_by(F('date').desc(nulls_last=True), '-id')[:3]) if actualite_obj.rubrique_id else []
    for a in voisines:
        _assurer_slug(a)
    debat_lie = actualite_obj.debat if actualite_obj.debat and actualite_obj.debat.is_public else None
    if debat_lie:
        _assurer_slug(debat_lie)
    return render(request, 'webpages/actualite-page.html', {
        'actualite': actualite_obj, 'voisines': voisines, 'debat_lie': debat_lie,
        'membre': _membre(request), 'est_admin': _est_admin(request.user),
    })


# =====================================================================
#  API DES ACTUALITÉS (appelée en JavaScript)
# =====================================================================
def _serialize_actualite(actualite: Actualite, request=None) -> dict:
    photo_url = actualite.photos.url if actualite.photos else None
    document_url = actualite.documents.url if actualite.documents else None
    if request is not None:
        if photo_url:
            photo_url = request.build_absolute_uri(photo_url)
        if document_url:
            document_url = request.build_absolute_uri(document_url)
    return {
        "id": actualite.id,
        "slug": actualite.slug,
        "intitule": actualite.intitule,
        "description": actualite.description,
        "photos": photo_url,
        "documents": document_url,
        "rubrique_id": actualite.rubrique_id,
        "sous_rubrique_id": actualite.sous_rubrique_id,
        "date": actualite.date.isoformat() if actualite.date else None,
        "is_public": actualite.is_public,
    }


def _extract_payload(request) -> dict:
    """Extrait les données depuis request.POST ou un corps JSON."""
    if request.POST:
        return request.POST.dict()
    if request.body:
        try:
            payload = json.loads(request.body.decode("utf-8"))
            return payload if isinstance(payload, dict) else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Corps JSON invalide.") from exc
    return {}


@require_GET
def liste_actualites(request):
    qs = Actualite.objects.select_related("rubrique", "sous_rubrique").order_by("-date", "-id")
    if not _est_admin(request.user):
        qs = qs.filter(is_public=True)                                 # ← corrigé : les brouillons étaient visibles par tous
    rub = _entier(request.GET.get("rubrique_id")) if request.GET.get("rubrique_id") else None
    sous = _entier(request.GET.get("sous_rubrique_id")) if request.GET.get("sous_rubrique_id") else None
    if request.GET.get("rubrique_id") and rub is None or request.GET.get("sous_rubrique_id") and sous is None:
        return JsonResponse({"error": "Identifiant invalide."}, status=400)   # ← corrigé : « abc » provoquait une erreur 500
    if rub is not None:
        qs = qs.filter(rubrique_id=rub)
    if sous is not None:
        qs = qs.filter(sous_rubrique_id=sous)
    if request.GET.get("is_public") is not None:
        val = request.GET["is_public"].strip().lower()
        if val in ("true", "1"):
            qs = qs.filter(is_public=True)
        elif val in ("false", "0"):
            qs = qs.filter(is_public=False)
    items = [_serialize_actualite(act, request) for act in qs[:500]]
    return JsonResponse({"results": items, "count": len(items)}, status=200)


@require_GET
def detail_actualite(request, slug: str):
    qs = Actualite.objects.select_related("rubrique", "sous_rubrique")
    if not _est_admin(request.user):
        qs = qs.filter(is_public=True)
    actualite_obj = qs.filter(slug=slug).order_by("-id").first()       # ← corrigé : deux slugs identiques faisaient planter la page
    if actualite_obj is None:
        return JsonResponse({"error": "Actualité introuvable."}, status=404)
    return JsonResponse(_serialize_actualite(actualite_obj, request), status=200)


@require_POST
@admin_requis_api                                                      # ← corrigé (faille grave) : n'importe qui pouvait créer ou modifier une actualité
def enregistrer_actualite_view(request, actualite_id: int | None = None):
    """Crée (POST /actualites/) ou met à jour (POST /actualites/<id>/) une actualité. @csrf_exempt retiré."""
    for fichier in request.FILES.values():
        if fichier.size > FICHIER_TAILLE_MAX:
            return JsonResponse({"error": f"« {fichier.name} » dépasse 10 Mo."}, status=400)
    photo = request.FILES.get("photos")
    erreur_photo = _image_invalide(photo, FICHIER_TAILLE_MAX) if photo else None
    if erreur_photo:
        return JsonResponse({"error": erreur_photo}, status=400)
    try:
        data = _extract_payload(request)
        if actualite_id is not None:
            data["id"] = actualite_id
        is_update = bool(data.get("id"))
        actualite = enregistrer_actualite(data=data, files=request.FILES)
        return JsonResponse(_serialize_actualite(actualite, request), status=200 if is_update else 201)
    except (ValueError, ValidationError, Rubrique.DoesNotExist, Sous_Rubrique.DoesNotExist, Actualite.DoesNotExist) as exc:
        message = exc.messages if hasattr(exc, "messages") else str(exc)
        return JsonResponse({"error": message}, status=400)


@require_http_methods(["DELETE"])
@admin_requis_api                                                      # ← corrigé (faille grave) : n'importe qui pouvait supprimer n'importe quelle actualité
def supprimer_actualite(request, actualite_id: int):
    actualite = get_object_or_404(Actualite, pk=actualite_id)
    actualite.delete()
    logger.info("Actualité %s supprimée par %s", actualite_id, request.user.pk)
    return JsonResponse({"deleted": True, "id": actualite_id}, status=200)


@require_GET
def sous_rubriques_par_rubrique(request, rubrique_id: int):
    sous_rubs = Sous_Rubrique.objects.filter(rubrique_id=rubrique_id).order_by("id")
    return JsonResponse({"sous_rubriques": [{"id": sr.id, "nom": str(sr)} for sr in sous_rubs]}, status=200)


@require_POST
@admin_requis_api                                                      # ← ajout
def ajouter_rubrique(request):
    nom = (request.POST.get("nom") or "").strip()[:150]
    if not nom:
        return JsonResponse({"error": "Le nom de la rubrique est obligatoire."}, status=400)
    rubrique = Rubrique.objects.create(nom=nom)
    return JsonResponse({"id": rubrique.id, "nom": str(rubrique)}, status=201)


@require_POST
@admin_requis_api                                                      # ← ajout
def ajouter_sous_rubrique(request):
    nom = (request.POST.get("nom") or "").strip()[:150]
    rubrique_id = _entier(request.POST.get("rubrique_id"))
    if not nom or rubrique_id is None:
        return JsonResponse({"error": "La rubrique et le nom sont obligatoires."}, status=400)
    rubrique = get_object_or_404(Rubrique, pk=rubrique_id)
    sous_rubrique = Sous_Rubrique.objects.create(nom=nom, rubrique=rubrique)
    return JsonResponse({"id": sous_rubrique.id, "nom": str(sous_rubrique), "rubrique_id": rubrique.id,
                         "rubrique_nom": str(rubrique)}, status=201)


@require_POST
@admin_requis                                                          # ← ajout
def supprimer_rubrique(request, rubrique_id: int):
    get_object_or_404(Rubrique, pk=rubrique_id).delete()
    return redirect("actualite")


@require_POST
@admin_requis                                                          # ← ajout
def supprimer_sous_rubrique(request, sous_rubrique_id: int):
    get_object_or_404(Sous_Rubrique, pk=sous_rubrique_id).delete()
    return redirect("actualite")


@require_POST
@admin_requis_api                                                      # ← ajout
def creer_debat_ajax(request):
    titre = (request.POST.get("titre") or "").strip()[:255]
    if not titre:
        return JsonResponse({"error": "Le titre est obligatoire."}, status=400)
    rubrique = None
    rubrique_id = _entier(request.POST.get("rubrique_id")) if request.POST.get("rubrique_id") else None
    if rubrique_id is not None:
        rubrique = get_object_or_404(Rubrique, pk=rubrique_id)

    champs = {"titre": titre, "resume": (request.POST.get("resume") or "").strip()[:5000], "rubrique": rubrique,
              "auteur": request.user}
    for _ in range(3):                                                 # ← corrigé : le numéro obligatoire n'était pas rempli
        try:
            with transaction.atomic():
                numero = (Debat.objects.aggregate(m=Max("numero"))["m"] or 0) + 1
                debat_obj = Debat.objects.create(numero=numero, **champs)
            break
        except IntegrityError:                                         # deux créations au même instant : on retente
            continue
    else:
        return JsonResponse({"error": "Création impossible, réessayez."}, status=409)

    return JsonResponse({
        "id": debat_obj.id,
        "titre": debat_obj.titre,
        "resume": debat_obj.resume,
        "rubrique": str(rubrique) if rubrique else "Général",
        "date_creation": debat_obj.date_creation.strftime("%d/%m/%Y"),
        "statut": debat_obj.statut,
    }, status=201)


@require_POST
@admin_requis_api                                                      # ← ajout
def toggle_statut_debat(request, debat_id: int):
    debat_obj = get_object_or_404(Debat, pk=debat_id)
    debat_obj.statut = Debat.STATUT_CLOS if debat_obj.statut == Debat.STATUT_OUVERT else Debat.STATUT_OUVERT
    debat_obj.save(update_fields=["statut", "updated_at"])
    return JsonResponse({"id": debat_obj.id, "statut": debat_obj.statut}, status=200)


@require_POST
def intervenir_debat(request, debat_id: int):
    """← ajout : réservé à l'équipe connectée ou à un membre connecté par code ; débat clos refusé ; messages limités."""
    admin = _est_admin(request.user)
    membre = None if admin else _membre(request)
    if not admin and membre is None:
        return JsonResponse({"error": "Connectez-vous pour intervenir."}, status=401)
    qui = f"u{request.user.pk}" if admin else f"m{membre.pk}"
    if _limite(f"intervention:{qui}", 20, 600):
        return _trop("Vous intervenez trop vite. Patientez quelques minutes.")

    _cloturer_echus()
    debat_obj = get_object_or_404(Debat, pk=debat_id)
    if debat_obj.statut != Debat.STATUT_OUVERT:
        return JsonResponse({"error": "Ce débat est clos."}, status=400)
    position = request.POST.get("position") or InterventionDebat.POSITION_NUANCE
    if position not in dict(InterventionDebat.POSITION_CHOICES):
        position = InterventionDebat.POSITION_NUANCE
    contenu = (request.POST.get("contenu") or "").strip()
    if not contenu:
        return JsonResponse({"error": "Le message ne peut pas être vide."}, status=400)
    if len(contenu) > 5000:
        return JsonResponse({"error": "Message trop long (5 000 caractères au maximum)."}, status=400)

    intervention = InterventionDebat.objects.create(
        debat=debat_obj,
        auteur=request.user if admin else None,
        personnel=membre,                                              # ← corrigé : l'intervention d'un membre n'est plus anonyme
        position=position,
        contenu=contenu,
    )
    _associer_contributeur(debat_obj, membre)                          # ← ajout
    return JsonResponse({"id": intervention.id, "debat_id": debat_obj.id}, status=201)
