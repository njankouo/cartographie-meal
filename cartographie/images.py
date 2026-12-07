# =====================================================================
#  MEAL Afrique : compression des images (photos des débats et des actualités)
#  À placer à côté de models.py : <votre_app>/images.py
#
#  Chaque photo envoyée devient :
#    - une image « grande » (1600 px de large au plus), pour la page du débat ou de l'actualité ;
#    - une « vignette » (640 px de large au plus), pour les cartes de l'accueil et les listes.
#  Format WebP (bien plus léger que JPEG), orientation du téléphone corrigée, données EXIF retirées
#  (elles peuvent contenir la position GPS de la prise de vue).
# =====================================================================
import logging
from io import BytesIO
from pathlib import Path

from django.core.files.base import ContentFile
from PIL import Image, ImageOps, features

logger = logging.getLogger(__name__)

GRANDE_LARGEUR = 1600
VIGNETTE_LARGEUR = 640
QUALITE_GRANDE = 80
QUALITE_VIGNETTE = 72
Image.MAX_IMAGE_PIXELS = 60_000_000           # refuse les images démesurées (protection mémoire)
WEBP = features.check("webp")                 # WebP si Pillow le gère, sinon JPEG


def _compresser(fichier, largeur_max, qualite):
    """Renvoie (contenu, extension) de l'image réduite et compressée."""
    fichier.seek(0)
    with Image.open(fichier) as im:
        im = ImageOps.exif_transpose(im)      # photo de téléphone prise « couchée » → remise droite
        if im.mode in ("P", "LA", "PA"):
            im = im.convert("RGBA")
        if im.mode not in ("RGB", "RGBA"):
            im = im.convert("RGB")
        if im.width > largeur_max:
            hauteur = round(im.height * largeur_max / im.width)
            im = im.resize((largeur_max, hauteur), Image.LANCZOS)
        tampon = BytesIO()
        if WEBP:
            im.save(tampon, "WEBP", quality=qualite, method=6)
            extension = "webp"
        else:
            if im.mode == "RGBA":
                fond = Image.new("RGB", im.size, (255, 255, 255))
                fond.paste(im, mask=im.split()[-1])
                im = fond
            im.save(tampon, "JPEG", quality=qualite, optimize=True, progressive=True)
            extension = "jpg"
    return ContentFile(tampon.getvalue()), extension


def traiter_image(instance, champ, champ_vignette, forcer=False):
    """
    À appeler dans save() AVANT super().save().
    - Nouvelle photo envoyée, photo sans vignette (anciennes fiches) ou forcer=True : remplace l'original
      par la version compressée et crée la vignette.
    - Photo retirée : efface aussi la vignette.
    Ne lève jamais d'erreur : en cas d'échec, l'image d'origine est gardée et l'incident est journalisé.
    """
    photo = getattr(instance, champ)
    vignette = getattr(instance, champ_vignette)

    if not photo:
        if vignette:
            vignette.delete(save=False)
        return

    nouvelle = not getattr(photo, "_committed", True)
    # vignette absente ou qui ne correspond plus à la photo (photo remplacée par un autre chemin) → on refait
    a_jour = bool(vignette) and Path(vignette.name).stem.startswith(Path(photo.name).stem + "-vignette")
    if not (nouvelle or forcer or not a_jour):
        return

    try:
        nom = Path(photo.name).stem[:80] or "image"
        ancien_original = None if nouvelle else photo.name
        grande, ext = _compresser(photo, GRANDE_LARGEUR, QUALITE_GRANDE)
        petite, ext_v = _compresser(photo, VIGNETTE_LARGEUR, QUALITE_VIGNETTE)
        if vignette:
            vignette.delete(save=False)                     # l'ancienne vignette ne sert plus
        photo.save(f"{nom}.{ext}", grande, save=False)
        vignette.save(f"{Path(photo.name).stem}-vignette.{ext_v}", petite, save=False)   # même racine que la photo
        if ancien_original and ancien_original != photo.name:
            photo.storage.delete(ancien_original)           # commande de rattrapage : l'original lourd est remplacé
    except Exception:
        logger.exception("Compression impossible pour %s.%s (image gardée telle quelle)", type(instance).__name__, champ)


def url_image(fichier):
    """Adresse d'un fichier, ou chaîne vide (fichier absent ou introuvable)."""
    try:
        return fichier.url if fichier else ""
    except ValueError:
        return ""


# ← ajout : portraits des membres (photo de profil → petit carré net, généré une seule fois)
AVATAR_TAILLE = 192                           # affiché à 32-48 px : 192 px reste net sur écran haute densité


def avatar_url(fichier, taille=AVATAR_TAILLE):
    """
    Adresse d'un portrait carré, léger (WebP ~6 Ko), recadré au centre et sans EXIF, créé à la première demande
    dans avatars/ puis réutilisé. La photo d'origine du membre n'est jamais modifiée.
    Renvoie "" si le membre n'a pas de photo ou si elle n'est pas une image lisible.
    """
    if not fichier:
        return ""
    import hashlib
    from django.core.cache import cache

    cle = "meal-avatar-" + hashlib.sha1(f"{fichier.name}|{taille}".encode()).hexdigest()[:20]
    deja = cache.get(cle)
    if deja is not None:
        return deja
    stockage = fichier.storage
    nom = f"avatars/{cle[12:]}.{'webp' if WEBP else 'jpg'}"
    url = ""
    try:
        if not stockage.exists(nom):
            with fichier.open("rb") as f, Image.open(f) as im:
                im = ImageOps.exif_transpose(im).convert("RGB")
                im = ImageOps.fit(im, (taille, taille), Image.LANCZOS, centering=(0.5, 0.4))   # visage souvent en haut
                tampon = BytesIO()
                if WEBP:
                    im.save(tampon, "WEBP", quality=78, method=6)
                else:
                    im.save(tampon, "JPEG", quality=80, optimize=True)
            nom = stockage.save(nom, ContentFile(tampon.getvalue()))
        url = stockage.url(nom)
    except Exception:
        logger.warning("Portrait impossible pour %s (initiales affichées à la place)", fichier.name)
    cache.set(cle, url, 24 * 3600)
    return url
