# Changelog

Tous les changements notables de ce projet seront documentés dans ce fichier.

Le format est basé sur [Keep a Changelog](https://keepachangelog.com/fr/1.0.0/),
et ce projet adhère au [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2024-01-15

### Ajouté
- Système d'authentification complet avec inscription/connexion
- Support OAuth pour Google, Facebook et Microsoft
- Gestion de profil utilisateur avec avatar
- Tableau de bord utilisateur
- Système de vérification email
- Réinitialisation de mot de passe
- Protection contre les attaques brute-force
- Gestion des sessions actives
- Interface responsive avec Bootstrap 5
- Script d'installation automatique
- Documentation complète en français
- Fichier composer.json avec toutes les dépendances

### Sécurité
- Hash BCrypt avec coût 12
- Protection CSRF sur tous les formulaires
- Validation et sanitization des données
- Protection XSS avec htmlspecialchars()
- Préparation des requêtes SQL (PDO)
- Tokens de session uniques
- Limitation des tentatives de connexion

### Dépendances
- league/oauth2-client 2.7.0+
- league/oauth2-google 4.0+
- league/oauth2-facebook 5.1+
- thenetworg/oauth2-azure 2.1+
- phpmailer/phpmailer 6.8+
- vlucas/phpdotenv 5.5+
- ramsey/uuid 4.7+
- robthree/twofactorauth 1.8+
- monolog/monolog 3.4+

## [0.9.0] - 2023-12-01

### Ajouté
- Version beta du système
- Structure de base des fichiers
- Connexion à la base de données
- Fonctions d'authentification de base
- Pages de login et register

## [0.8.0] - 2023-11-15

### Ajouté
- Structure initiale du projet
- Configuration de base
- Documentation technique
- Exemples de code
