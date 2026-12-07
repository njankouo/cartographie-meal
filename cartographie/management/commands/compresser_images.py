# MEAL Afrique : compresse les photos déjà enregistrées (débats et actualités) et crée leurs vignettes.
# Emplacement : <votre_app>/management/commands/compresser_images.py
# Utilisation (une seule fois, après la migration) :  python manage.py compresser_images
from importlib import import_module

from django.apps import apps
from django.core.management.base import BaseCommand


def _modele(nom, champ):
    return next(m for m in apps.get_models() if m.__name__ == nom and any(f.name == champ for f in m._meta.fields))


class Command(BaseCommand):
    help = "Compresse les photos existantes des débats et des actualités et crée les vignettes manquantes."

    def handle(self, *args, **options):
        Debat, Actualite = _modele("Debat", "photo_mini"), _modele("Actualite", "photos_mini")
        images = import_module(Debat.__module__.rsplit(".", 1)[0] + ".images")
        total = 0
        for Modele, champ, mini in ((Debat, "photo", "photo_mini"), (Actualite, "photos", "photos_mini")):
            for obj in Modele.objects.exclude(**{champ: ""}).exclude(**{champ + "__isnull": True}):
                avant = getattr(obj, champ).name
                images.traiter_image(obj, champ, mini)              # ne fait rien si la vignette est déjà à jour
                if getattr(obj, champ).name == avant and getattr(obj, mini):
                    continue
                # update() : n'appelle pas save(), donc ne touche ni aux dates ni au reste de la fiche
                Modele.objects.filter(pk=obj.pk).update(**{champ: getattr(obj, champ).name, mini: getattr(obj, mini).name or None})
                total += 1
                self.stdout.write(f"  {Modele.__name__} {obj.pk} : {getattr(obj, champ).name}")
        self.stdout.write(self.style.SUCCESS(f"{total} image(s) traitée(s)."))
