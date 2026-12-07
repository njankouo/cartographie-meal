from datetime import date, datetime
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone
from django.utils.text import slugify
from PIL import Image, UnidentifiedImageError
from .models import Actualite, Rubrique, Sous_Rubrique


def _generate_unique_slug(intitule: str | None, instance_id: int | None = None) -> str:
    base_slug = slugify(intitule or "") or "actualite"
    slug = base_slug[:255]
    counter = 1

    qs = Actualite.objects.filter(slug=slug)
    if instance_id is not None:
        qs = qs.exclude(pk=instance_id)

    while qs.exists():
        suffix = f"-{counter}"
        slug = f"{base_slug[: 255 - len(suffix)]}{suffix}"
        qs = Actualite.objects.filter(slug=slug)
        if instance_id is not None:
            qs = qs.exclude(pk=instance_id)
        counter += 1

    return slug


def _parse_date(value: date | datetime | str | None) -> date | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        for fmt in ("%Y-%m-%d", "%d/%m/%Y"):
            try:
                return datetime.strptime(value.strip(), fmt).date()
            except ValueError:
                continue
    raise ValueError(f"Format de date invalide : {value}")


def _parse_bool(value: bool | str | int | None) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ("true", "1", "yes", "oui", "on"):
            return True
        if normalized in ("false", "0", "no", "non", "off"):
            return False
    return None


def _validate_image(uploaded_file) -> None:
    try:
        uploaded_file.seek(0)
        with Image.open(uploaded_file) as img:
            img.verify()
        uploaded_file.seek(0)
    except (UnidentifiedImageError, OSError) as exc:
        raise ValidationError("Le fichier fourni pour 'photos' n'est pas une image valide.") from exc


@transaction.atomic
def enregistrer_actualite(data: dict, files: dict | None = None) -> Actualite:
    files = files or {}
    actualite_id = data.get("id")

    if actualite_id:
        actualite = Actualite.objects.select_for_update().get(pk=actualite_id)
    else:
        actualite = Actualite()

    if "intitule" in data:
        actualite.intitule = data["intitule"]

    if "description" in data:
        actualite.description = data["description"]

    if "rubrique" in data or "rubrique_id" in data:
        rubrique_val = data.get("rubrique", data.get("rubrique_id"))
        if isinstance(rubrique_val, Rubrique):
            actualite.rubrique = rubrique_val
        elif rubrique_val in (None, ""):
            actualite.rubrique = None
        else:
            actualite.rubrique = Rubrique.objects.get(pk=rubrique_val)

    if "sous_rubrique" in data or "sous_rubrique_id" in data:
        sous_rub_val = data.get("sous_rubrique", data.get("sous_rubrique_id"))
        if isinstance(sous_rub_val, Sous_Rubrique):
            actualite.sous_rubrique = sous_rub_val
        elif sous_rub_val in (None, ""):
            actualite.sous_rubrique = None
        else:
            actualite.sous_rubrique = Sous_Rubrique.objects.get(pk=sous_rub_val)

    if "date" in data:
        actualite.date = _parse_date(data["date"])
    elif actualite.pk is None and actualite.date is None:
        actualite.date = timezone.localdate()

    if "is_public" in data:
        actualite.is_public = _parse_bool(data["is_public"])
    elif actualite.pk is None and actualite.is_public is None:
        actualite.is_public = False

    if "photos" in files and files["photos"]:
        _validate_image(files["photos"])
        actualite.photos = files["photos"]

    if "documents" in files and files["documents"]:
        actualite.documents = files["documents"]

    if data.get("slug"):
        actualite.slug = _generate_unique_slug(data["slug"], instance_id=actualite.pk)
    elif not actualite.slug and actualite.intitule:
        actualite.slug = _generate_unique_slug(actualite.intitule, instance_id=actualite.pk)

    actualite.full_clean()
    actualite.save()
    return actualite