from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static
from . import views

urlpatterns = [
    path('', views.index, name='index'),
     
    path('Inscription-meal-afrique/', views.MealAfrique, name='Inscription-meal-afrique'),
    
    path('count-members/', views.CountMembers, name='count-members'),
    
    path('check-email/', views.check_email_ajax, name='check-email'),
    
    path('synchronisation-data/', views.register_expert, name='synchronisation-data'),
    
    path('Information-members/', views.Information_members, name='Information-members'),
    
    path('cartographie-users/', views.Cartographie, name='cartographie-users'),
    
    path('Edition-Profil/', views.EditProfil, name='Edition-Profil'),
    
    path('Update-profil/', views.Updateprofil, name='Update-profil'),
    
    path('my-card-meal-afrique/', views.myCard, name='my-card-meal-afrique'),
    
    path('count-male-and-female/', views.count_male_and_female, name='count-members-male-and-female'),
    
    path('count-members-of-countries/', views.group_member_by_country, name='count-members-of-countries'),
    
    path('members-meal-afrique/<str:country>/', views.memberscountry, name='members-meal-afrique'),
    
    path('profil-expert/', views.ProfilExpert, name='profil-expert'),
    
    path('api/get-cities/', views.get_cities_by_country, name='api_get_cities'),

    path('create-cartographie-meal/', views.secure_create_or_update_personnel, name='create-cartographie-meal'),

    path('authentification/', views.authentification, name='authentification'),

    path('admin-auth/send-code/', views.VerificationEmailUser, name='admin-auth-send-code'),

    path('dashboard/', views.dashboard, name='dashboard'),

    # ← corrigé : pointait vers ValiderCodeView, qui ne lit pas le JSON envoyé par la page et ne connecte jamais personne
    path('admin-auth/verify-code/', views.VerifyCodeUser, name='admin-auth-verify-code'),

    path('verification-otp/', views.VerificationCodeUser, name='verification-otp'),

    path('verification_otp_view/', views.verification_otp_view, name='verification_otp_view'),

    path('deconnexion-view/', views.deconnexion_view, name='deconnexion-view'),

    path('check_email_page/', views.check_email_page, name='check_email_page'),

    path('send-mail/', views.send_mail, name='send-mail'),

    path('actualite/', views.actualite, name='actualite'),

    path('logout_admin/', views.logout_admin, name='logout_admin'),

    path('zone-intervention/', views.zone_intervention, name='zone-intervention'),

    path('expert/partage/<uuid:token>/', views.ProfilExpertPublic, name='profil_expert_public'),

    path('debat-nouveau/', views.DebatNouveau, name='debat-nouveau'),

    path('gestion-rubrique-ajouter/', views.AddRubrique, name='gestion-rubrique-ajouter'),

    path('debats/',views.debat, name='debats'),

    # ← corrigé : « rubriques/ajouter/ » et « sous-rubriques/ajouter/ » étaient déclarées deux fois (gardées plus bas)
    path("actualites/enregistrer/", views.enregistrer_actualite_view, name="creer_actualite"),
    path("actualites/<int:actualite_id>/enregistrer/", views.enregistrer_actualite_view, name="modifier_actualite"),
    path("actualites/<int:actualite_id>/supprimer/", views.supprimer_actualite, name="supprimer_actualite"),
    path("actualites/<slug:slug>/", views.detail_actualite, name="detail_actualite"),

    path('debat/<int:pk>/rattacher/', views.debat_rattacher, name='debat-rattacher'),
    path('debat/<int:pk>/retirer/<int:actualite_pk>/', views.debat_retirer, name='debat-retirer'),
    path('debat/<int:pk>/supprimer/', views.debat_supprimer, name='debat-supprimer'),


    # Rubriques & Sous-rubriques
    path("rubriques/ajouter/", views.ajouter_rubrique, name="ajouter_rubrique"),
    path("rubriques/<int:rubrique_id>/supprimer/", views.supprimer_rubrique, name="supprimer_rubrique"),
    path(
        "rubriques/<int:rubrique_id>/sous-rubriques/",
        views.sous_rubriques_par_rubrique,
        name="sous_rubriques_par_rubrique",
    ),
    path("sous-rubriques/ajouter/", views.ajouter_sous_rubrique, name="ajouter_sous_rubrique"),
    path("sous-rubriques/<int:sous_rubrique_id>/supprimer/", views.supprimer_sous_rubrique, name="supprimer_sous_rubrique"),


    path("debats/creer/", views.creer_debat_ajax, name="creer_debat_ajax"),
    path("debats/<int:debat_id>/toggle-statut/", views.toggle_statut_debat, name="toggle_statut_debat"),
    path("debats/<int:debat_id>/intervenir/", views.intervenir_debat, name="intervenir_debat"),

    path("debats/<int:pk>/modifier/", views.debat, name="debat-modifier"),

    # ← ajout : pages publiques du journal et modération
    path("journal/debats/<slug:slug>/", views.debat_public, name="debat-public"),
    path("journal/<slug:slug>/", views.actualite_page, name="acticle-detail"),   # nom attendu par Actualite.get_absolute_url
    path("interventions/<int:pk>/moderer/", views.moderer_intervention, name="moderer-intervention"),
    path("debats/<int:pk>/cosignataires/", views.debat_cosignataires, name="debat-cosignataires"),
    path("debats/<int:pk>/cloturer/", views.debat_cloturer, name="debat-cloturer"),          # ← ajout : clôture + envoi de la synthèse
    path("debats/<int:pk>/contributeurs/", views.debat_contributeurs, name="debat-contributeurs"),   # ← ajout : table Contributeur
    path("api/personnel/recherche/", views.personnel_recherche, name="personnel-recherche"),          # ← ajout


]
if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)

if settings.DEBUG:
    import debug_toolbar
    urlpatterns = [
        path('__debug__/', include(debug_toolbar.urls)),
    ] + urlpatterns