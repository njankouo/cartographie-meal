# MEAL Afrique : remplit la table « Contributeur » à partir des interventions déjà publiées.
# Emplacement : <votre_app>/management/commands/synchroniser_contributeurs.py
# Utilisation (une fois, après la migration ; sans risque si relancée) :  python manage.py synchroniser_contributeurs
from django.apps import apps
from django.core.management.base import BaseCommand


def _modele(nom):
    return next(m for m in apps.get_models() if m.__name__ == nom)


class Command(BaseCommand):
    help = "Associe à chaque débat les membres qui y ont publié une intervention (table Contributeur)."

    def handle(self, *args, **options):
        Contributeur, Intervention = _modele("Contributeur"), _modele("InterventionDebat")
        existants = set(Contributeur.objects.values_list("debat_id", "personnel_id"))
        couples = set(Intervention.objects.filter(statut="publiee", personnel__isnull=False)
                      .values_list("debat_id", "personnel_id").distinct())
        nouveaux = [Contributeur(debat_id=d, personnel_id=p) for d, p in sorted(couples - existants)]
        Contributeur.objects.bulk_create(nouveaux, ignore_conflicts=True)
        self.stdout.write(self.style.SUCCESS(f"{len(nouveaux)} contributeur(s) ajouté(s), {len(existants)} déjà présent(s)."))
