# MEAL Afrique : clôt les débats dont la date de clôture est passée.
# Emplacement : <votre_app>/management/commands/cloturer_debats.py
# À planifier chaque nuit (crontab) :  5 0 * * *  cd /chemin/projet && venv/bin/python manage.py cloturer_debats
# (Les pages publiques le font aussi au passage : ce n'est qu'une sécurité.)
from django.apps import apps
from django.core.management.base import BaseCommand
from django.utils import timezone


class Command(BaseCommand):
    help = "Passe au statut « clos » les débats ouverts dont la date de clôture est dépassée."

    def handle(self, *args, **options):
        Debat = next(m for m in apps.get_models() if m.__name__ == "Debat" and hasattr(m, "STATUT_CLOS"))
        n = (Debat.objects.filter(statut=Debat.STATUT_OUVERT, date_cloture__lt=timezone.localdate())
             .update(statut=Debat.STATUT_CLOS, updated_at=timezone.now()))
        self.stdout.write(self.style.SUCCESS(f"{n} débat(s) clos."))
