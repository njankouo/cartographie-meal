from django.db import models
from django.contrib.auth.models import User
from django.urls import reverse
from django.utils.text import slugify
import uuid
from django.utils import timezone

from .images import traiter_image, url_image          # ← ajout : compression des photos

# Create your models here.
class ProfilMeal(models.Model):
    code = models.CharField(max_length=255, null=True)
    intitule = models.CharField(max_length=255)
    description_fr = models.TextField()
    description_en = models.TextField()

    def __str__(self):                                    # ← ajout : affichait « ProfilMeal object (3) »
        return self.intitule or f"Profil {self.pk}"
class DomaineExpertise(models.Model):
    code = models.CharField(max_length=100, unique=True)
    intitule = models.CharField(max_length=255)
    description = models.TextField()

    def __str__(self):
        return self.intitule
class SecteurIntervention(models.Model):
    code = models.CharField(max_length=100, unique=True)
    intitule = models.CharField(max_length=255)
    description = models.TextField()

    def __str__(self):
        return self.intitule
class OutilsMeal(models.Model):
    code = models.CharField(max_length=255, null=True, blank=True)
    intitule = models.CharField(max_length=255)
    description_fr = models.TextField(null=True, blank=True)
    description_en = models.TextField(null=True, blank=True)

    def __str__(self):
        return self.intitule
class DisponibilityType(models.Model):
    code = models.CharField(max_length=100, unique=True)
    intitule = models.CharField(max_length=255)
    description = models.TextField()

    def __str__(self):
        return self.intitule
class Personnel(models.Model):
    token = models.UUIDField(default=uuid.uuid4, null=True, blank=True)
    nom	= models.CharField(max_length=128,blank=True,null=True)
    prenom = models.CharField(max_length=128,blank=True,null=True)
    mail = models.CharField(max_length=128,blank=True,null=True)
    tel = models.CharField(max_length=128,blank=True,null=True)
    photo = models.FileField(blank=True,null=True)
    sexe= models.CharField(max_length=255,null=True,blank=True)
    bd_user = models.OneToOneField(User,blank=True,null=True,on_delete = models.SET_NULL)
    
    fonction = models.CharField(max_length = 255, null=True)

    country = models.CharField(max_length=128,blank=True,null=True)

    pays = models.CharField(max_length=255)

    ville = models.CharField(max_length=255)

    is_active = models.BooleanField(default=False)
    
    collaborateurs = models.ManyToManyField('self', symmetrical=False, blank=True, related_name='parent')

    nationalite = models.CharField(max_length=255, null=True)

    code = models.CharField(max_length=255, null=True)

    parcours_meal = models.TextField(null=True)

    date_enregistrement = models.DateField(null=True)

    current_profil = models.ForeignKey(ProfilMeal, on_delete=models.CASCADE, null=True)

    years_expertise = models.IntegerField(null=True)

    level_expertise = models.CharField(max_length=255, null=True)

    is_speeck_french = models.BooleanField(default=False)

    is_speeck_english = models.BooleanField(default=False)

    other_language = models.TextField(max_length=255)

    bio = models.TextField(null=True)
    
    profil_linkedin = models.URLField(max_length=255, null=True)
    
    organization_type = models.CharField(max_length=255, null=True)
    
    
    fonction_organization = models.CharField(max_length=255, null=True)
    
    
    cartographie_is_valid = models.BooleanField(default=False)

    longitude = models.IntegerField(null=True)

    lattitude = models.IntegerField(null=True)

    consentement = models.BooleanField(default=False)

    def __str__(self):
        return self.code or f"{self.nom} {self.prenom}"
    

class ProfilPersonnel(models.Model):
    profil = models.ForeignKey(ProfilMeal, on_delete=models.CASCADE, null=True)
    personnel = models.ForeignKey(Personnel, on_delete=models.CASCADE, null=True)
    year_experience= models.IntegerField(null=True)



class PersonnelDomaine(models.Model):
    personnel = models.ForeignKey(Personnel, on_delete=models.CASCADE, null=True)
    domaine = models.ForeignKey(DomaineExpertise, on_delete=models.CASCADE, null=True)



class PersonnelSecteurIntervention(models.Model):
    personnel = models.ForeignKey(Personnel, on_delete=models.CASCADE, null=True)
    secteur_intervention = models.ForeignKey(SecteurIntervention, on_delete=models.CASCADE, null=True)


class PersonnelOutilMeal(models.Model):
    personnel = models.ForeignKey(Personnel, on_delete=models.CASCADE, null=True)
    outil_meal = models.ForeignKey(OutilsMeal, on_delete=models.CASCADE, null=True)



class PersonnelDisponibilityType(models.Model):

    personnel = models.ForeignKey(Personnel, on_delete=models.CASCADE, null=True)
    type_disponibilite = models.ForeignKey(DisponibilityType, on_delete=models.CASCADE, null=True)
class Baniere(models.Model):
    nom = models.CharField(max_length=255,null=True,blank=True)

    logo = models.FileField(null=True,blank=True)

    def __str__(self):                                    # ← ajout
        return self.nom or f"Bannière {self.pk}"

class Rubrique(models.Model):
    nom = models.CharField(max_length=255,null=True,blank=True)

    def __str__(self):                                    # ← ajout : les listes affichaient « Rubrique object (1) »
        return self.nom or "(sans nom)"

class Sous_Rubrique(models.Model):
    nom = models.CharField(max_length=255,null=True,blank=True)
    rubrique = models.ForeignKey(Rubrique,on_delete = models.SET_NULL,null=True,blank=True)

    def __str__(self):                                    # ← ajout
        return self.nom or "(sans nom)"



class Actualite(models.Model):
    slug = models.SlugField(max_length=255, null=True, blank=True)
    intitule = models.CharField(null=True,blank=True,max_length=255)
    description = models.TextField(null=True,blank=True)
    photos = models.ImageField(null=True,blank=True)
    photos_mini = models.ImageField(upload_to="actualites/vignettes/", null=True, blank=True, editable=False)   # ← ajout (migration) : vignette compressée
    documents = models.FileField(null=True,blank=True)
    rubrique = models.ForeignKey(Rubrique,on_delete = models.SET_NULL,null=True,blank=True, related_name='rubrique')
    sous_rubrique = models.ForeignKey(Sous_Rubrique,on_delete = models.SET_NULL,null=True,blank=True, related_name='sous_rubrique')
    date = models.DateField(null=True,blank=True)
    is_public = models.BooleanField(null=True)

    # ← ajout (migration nécessaire) : débat auquel l'actualité contribue.
    # La page d'un débat (« Contributions rattachées ») s'en sert ; sans ce champ, elle plantait.
    debat = models.ForeignKey(
        "Debat",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="contributions",
    )

    def __str__(self):                                    # ← ajout
        return self.intitule or f"Actualité {self.pk}"

    def save(self, *args, **kwargs):
        # Génère automatiquement le slug à partir du titre s'il n'existe pas
        # ← corrigé : deux actualités au même titre avaient le même slug (la page de détail plantait)
        if not self.slug:
            base = slugify(self.intitule or "")[:240] or "actualite"
            candidat, n = base, 1
            autres = Actualite.objects.exclude(pk=self.pk)
            while autres.filter(slug=candidat).exists():
                n += 1
                candidat = f"{base}-{n}"
            self.slug = candidat
        champs_limites = kwargs.get("update_fields")
        if champs_limites is None or "photos" in champs_limites:   # save(update_fields=[...]) sans la photo : on n'y touche pas
            traiter_image(self, "photos", "photos_mini")      # ← ajout : photo compressée + vignette
        super().save(*args, **kwargs)

    @property
    def image_url(self):                                  # ← ajout : grande image (page de l'actualité)
        return url_image(self.photos)

    @property
    def vignette_url(self):                               # ← ajout : petite image (cartes et listes)
        return url_image(self.photos_mini) or url_image(self.photos)
    
    def get_absolute_url(self):
      
        return reverse('acticle-detail', kwargs={'slug': self.slug})

class SousActualite(models.Model):
    slug = models.SlugField(max_length=255, null=True, blank=True)
    intitule=models.CharField(null=True,max_length=255)
    description= models.TextField(null=True)
    photos = models.ImageField(upload_to="generate_filename", blank=True, null=True)
    documents = models.FileField(upload_to="generate_filename", blank=True, null=True)
    actualite=models.ForeignKey(Actualite,null=True,on_delete = models.SET_NULL, related_name='actualite')
    baniere= models.ForeignKey(Baniere,on_delete = models.SET_NULL,null=True)
  
    date = models.DateField(null=True,blank=True)
    
    
    def save(self, *args, **kwargs):
        # Génère automatiquement le slug à partir du titre s'il n'existe pas
        if not self.slug:
            self.slug = slugify(self.intitule)
        super().save(*args, **kwargs)
    
    def get_absolute_url(self):
      
        return reverse('article-connexe', kwargs={'slug': self.slug})

class OtpPersonnel(models.Model):
    personnel = models.ForeignKey(Personnel, on_delete=models.CASCADE)
    created_at = models.DateTimeField(auto_now_add=True)  # Enregistre automatiquement l'heure exacte de création
    code = models.CharField(max_length=6)                 # CharField recommandé au cas où le code commence par '0'
    expires_at = models.DateTimeField()                   # Stocke la date et l'heure exactes d'expiration
    is_used = models.BooleanField(default=False)          # Pour s'assurer qu'un code ne sert qu'une seule fois

    def __str__(self):
        return f"OTP pour {self.personnel} - Expire à {self.expires_at}"


class ZoneINterventionPersonnel(models.Model):
    country = models.CharField(max_length=128,blank=True,null=True)
    personnel = models.ForeignKey(Personnel, on_delete=models.CASCADE)


class UserDeviceToken(models.Model):
    PLATFORM_CHOICES = [
        ("android", "Android"),
        ("ios", "iOS"),
        ("web", "Web"),
    ]

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="device_tokens",
    )
    token = models.CharField(max_length=512, unique=True)
    platform = models.CharField(max_length=20, choices=PLATFORM_CHOICES, default="android")
    is_active = models.BooleanField(default=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.user} ({self.platform})"

class Debat(models.Model):
    STATUT_OUVERT = "ouvert"
    STATUT_CLOS = "clos"
    STATUT_CHOICES = [
        (STATUT_OUVERT, "Ouvert"),
        (STATUT_CLOS, "Clos"),
    ]

    numero = models.PositiveIntegerField(unique=True, null=True, blank=True, db_index=True)
    slug = models.SlugField(max_length=255, unique=True, null=True, blank=True, db_index=True)
    titre = models.CharField(max_length=255)
    resume = models.TextField(null=True, blank=True)
    description = models.TextField(null=True, blank=True)

    # Positions optionnelles pour structurer le débat
    position_pour = models.CharField(max_length=255, null=True, blank=True)
    position_contre = models.CharField(max_length=255, null=True, blank=True)

    photo = models.ImageField(upload_to="debats/photos/", null=True, blank=True)
    photo_mini = models.ImageField(upload_to="debats/vignettes/", null=True, blank=True, editable=False)   # ← ajout (migration)
    document = models.FileField(upload_to="debats/documents/", null=True, blank=True)

    rubrique = models.ForeignKey(
        "Rubrique",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="debats",
    )
    sous_rubrique = models.ForeignKey(
        "Sous_Rubrique",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="debats",
    )
    actualite_liee = models.ForeignKey(
        "Actualite",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="debats",
    )

    auteur = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="debats_crees",
    )

    statut = models.CharField(max_length=20, choices=STATUT_CHOICES, default=STATUT_OUVERT)
    is_public = models.BooleanField(default=True)
    date_creation = models.DateField(default=timezone.localdate)
    date_cloture = models.DateField(null=True, blank=True)
    # ← ajout (migration) : ce que le débat a produit, publié à la clôture
    synthese = models.TextField(null=True, blank=True)
    recommandations = models.TextField(null=True, blank=True)
    # ← ajout (migration) : synthèse au format document (PDF, Word…), jointe aux e-mails envoyés à la clôture
    synthese_document = models.FileField(upload_to="debats/syntheses/", null=True, blank=True)
    # ← ajout (migration) : membres associés au débat. Table de liaison « Contributeur » (plusieurs à plusieurs) :
    #   remplie automatiquement à chaque intervention, et complétée à la main par le super administrateur.
    contributeurs = models.ManyToManyField("Personnel", through="Contributeur", related_name="debats_contribues", blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-date_creation", "-id"]
        verbose_name = "Débat"
        verbose_name_plural = "Débats"

    def __str__(self):
        if self.numero:
            return f"N°{self.numero} — {self.titre}"
        return self.titre

    @property
    def is_closed(self) -> bool:
        return self.statut == self.STATUT_CLOS

    def save(self, *args, **kwargs):
        if self.numero is None:
            last_num = (
                Debat.objects.exclude(pk=self.pk)
                .aggregate(max_num=models.Max("numero"))["max_num"]
                or 0
            )
            self.numero = last_num + 1

        if not self.slug and self.titre:
            base = slugify(self.titre)[:245] or "debat"
            candidate = base
            counter = 1
            qs = Debat.objects.exclude(pk=self.pk)
            while qs.filter(slug=candidate).exists():
                candidate = f"{base}-{counter}"
                counter += 1
            self.slug = candidate

        champs_limites = kwargs.get("update_fields")
        if champs_limites is None or "photo" in champs_limites:
            traiter_image(self, "photo", "photo_mini")        # ← ajout : photo compressée + vignette
        super().save(*args, **kwargs)

    @property
    def image_url(self):
        return url_image(self.photo)

    @property
    def vignette_url(self):
        return url_image(self.photo_mini) or url_image(self.photo)

    def get_absolute_url(self):                           # ← ajout : page publique du débat
        return reverse('debat-public', kwargs={'slug': self.slug})

class InterventionDebat(models.Model):
    # ← ajout (migration) : position, modération, réponses, et le membre qui parle
    POSITION_A = "pour"
    POSITION_B = "contre"
    POSITION_NUANCE = "nuance"
    POSITION_CHOICES = [(POSITION_A, "Approche A"), (POSITION_B, "Approche B"), (POSITION_NUANCE, "Nuancé")]
    STATUT_PUBLIEE = "publiee"
    STATUT_MASQUEE = "masquee"
    STATUT_CHOICES = [(STATUT_PUBLIEE, "Publiée"), (STATUT_MASQUEE, "Masquée")]
    SEUIL_SIGNALEMENTS = 3              # masquée automatiquement en attendant l'équipe

    debat = models.ForeignKey(
        Debat,
        on_delete=models.CASCADE,
        related_name="interventions",
    )
    personnel = models.ForeignKey(
        Personnel,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="interventions_debat",
    )
    parent = models.ForeignKey(
        "self",
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="reponses",
    )
    position = models.CharField(max_length=10, choices=POSITION_CHOICES, default=POSITION_NUANCE)
    statut = models.CharField(max_length=10, choices=STATUT_CHOICES, default=STATUT_PUBLIEE, db_index=True)
    signalements = models.PositiveIntegerField(default=0)
    motif_masquage = models.CharField(max_length=255, blank=True, default="")
    auteur = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="interventions_debat",
    )
    contenu = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at", "id"]
        verbose_name = "Intervention de débat"
        verbose_name_plural = "Interventions de débat"

    def __str__(self):
        return f"Intervention #{self.pk} - {self.debat}"

    @property
    def nom_auteur(self):
        if self.personnel:
            return " ".join(x for x in (self.personnel.prenom, self.personnel.nom) if x) or "Membre MEAL Afrique"
        if self.auteur:
            return self.auteur.get_full_name() or "Équipe MEAL Afrique"
        return "Membre MEAL Afrique"

class CoSignature(models.Model):
    """← ajout (migration) : membre qui co-signe la synthèse d'un débat (choisi par l'équipe parmi ceux qui ont intervenu)."""
    SEUIL_PART = 5                      # % de contribution à partir duquel l'équipe se voit proposer le membre

    debat = models.ForeignKey(Debat, on_delete=models.CASCADE, related_name="cosignatures")
    personnel = models.ForeignKey(Personnel, on_delete=models.CASCADE, related_name="cosignatures")
    part = models.PositiveSmallIntegerField(default=0)          # part de la contribution au moment de l'ajout, en %
    ajoute_par = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    ajoute_le = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-part", "ajoute_le"]
        constraints = [models.UniqueConstraint(fields=["debat", "personnel"], name="cosignature_unique")]
        verbose_name = "Co-signature"

    def __str__(self):
        return f"{self.personnel} · {self.debat}"


class EnvoiSynthese(models.Model):
    """← ajout (migration) : trace de chaque e-mail de synthèse envoyé à un membre à la clôture d'un débat."""
    STATUT_ENVOYE = "envoye"
    STATUT_ECHEC = "echec"
    STATUT_CHOICES = [(STATUT_ENVOYE, "Envoyé"), (STATUT_ECHEC, "Échec")]

    debat = models.ForeignKey(Debat, on_delete=models.CASCADE, related_name="envois_synthese")
    personnel = models.ForeignKey(Personnel, on_delete=models.CASCADE, related_name="syntheses_recues")
    email = models.CharField(max_length=254)
    statut = models.CharField(max_length=10, choices=STATUT_CHOICES, default=STATUT_ENVOYE)
    erreur = models.CharField(max_length=255, blank=True, default="")
    envoye_par = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    envoye_le = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-envoye_le"]
        verbose_name = "Envoi de synthèse"
        verbose_name_plural = "Envois de synthèse"

    def __str__(self):
        return f"{self.debat} → {self.email} ({self.get_statut_display()})"


class Contributeur(models.Model):
    """
    ← ajout (migration) : table de liaison Débat ↔ Personnel (plusieurs à plusieurs).
    Un membre peut contribuer à plusieurs débats, un débat réunit plusieurs membres.
    """
    ROLE_INTERVENANT = "intervenant"
    ROLE_EXPERT = "expert"
    ROLE_MODERATEUR = "moderateur"
    ROLE_RAPPORTEUR = "rapporteur"
    ROLE_CHOICES = [
        (ROLE_INTERVENANT, "Intervenant"),
        (ROLE_EXPERT, "Expert invité"),
        (ROLE_MODERATEUR, "Modérateur"),
        (ROLE_RAPPORTEUR, "Rapporteur"),
    ]

    debat = models.ForeignKey(Debat, on_delete=models.CASCADE, related_name="liens_contributeurs")
    personnel = models.ForeignKey(Personnel, on_delete=models.CASCADE, related_name="contributions_debats")
    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default=ROLE_INTERVENANT)
    ordre = models.PositiveSmallIntegerField(default=100)          # plus petit = affiché en premier
    ajoute_par = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    ajoute_le = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "cartographie_contributeur"
        ordering = ["ordre", "ajoute_le"]
        constraints = [models.UniqueConstraint(fields=["debat", "personnel"], name="contributeur_unique")]
        indexes = [models.Index(fields=["personnel", "debat"])]
        verbose_name = "Contributeur"
        verbose_name_plural = "Contributeurs"

    def __str__(self):
        return f"{self.personnel} · {self.debat} ({self.get_role_display()})"
