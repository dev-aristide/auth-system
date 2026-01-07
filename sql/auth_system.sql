-- ============================================
-- Système d'Authentification avec OAuth
-- Base de données: auth_system
-- Version: 2.0
-- Date: 2024
-- ============================================

-- Création de la base de données
CREATE DATABASE IF NOT EXISTS `auth_system`
CHARACTER SET utf8mb4 
COLLATE utf8mb4_unicode_ci;

USE `auth_system`;

-- ============================================
-- TABLE: users
-- Stocke les informations des utilisateurs
-- ============================================
CREATE TABLE `users` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `username` VARCHAR(50) NOT NULL,
    `email` VARCHAR(100) NOT NULL,
    `password_hash` VARCHAR(255) DEFAULT NULL,
    `provider` ENUM('local', 'google', 'facebook', 'microsoft', 'github', 'twitter') DEFAULT 'local',
    `provider_id` VARCHAR(255) DEFAULT NULL,
    
    -- Informations personnelles
    `first_name` VARCHAR(50) DEFAULT NULL,
    `last_name` VARCHAR(50) DEFAULT NULL,
    `birth_date` DATE DEFAULT NULL,
    `gender` ENUM('male', 'female', 'other', 'prefer_not_to_say') DEFAULT NULL,
    `phone` VARCHAR(20) DEFAULT NULL,
    `bio` TEXT DEFAULT NULL,
    
    -- Avatar et médias
    `avatar_url` VARCHAR(500) DEFAULT NULL,
    `cover_url` VARCHAR(500) DEFAULT NULL,
    
    -- Adresse
    `address` VARCHAR(255) DEFAULT NULL,
    `city` VARCHAR(100) DEFAULT NULL,
    `state` VARCHAR(100) DEFAULT NULL,
    `country` VARCHAR(100) DEFAULT NULL,
    `zip_code` VARCHAR(20) DEFAULT NULL,
    
    -- Statut et rôles
    `role` ENUM('user', 'moderator', 'admin', 'super_admin') DEFAULT 'user',
    `is_active` BOOLEAN DEFAULT TRUE,
    `is_verified` BOOLEAN DEFAULT FALSE,
    `is_banned` BOOLEAN DEFAULT FALSE,
    `ban_reason` TEXT DEFAULT NULL,
    `ban_expires` DATETIME DEFAULT NULL,
    
    -- Sécurité et vérification
    `email_verified` BOOLEAN DEFAULT FALSE,
    `phone_verified` BOOLEAN DEFAULT FALSE,
    `two_factor_enabled` BOOLEAN DEFAULT FALSE,
    `two_factor_secret` VARCHAR(255) DEFAULT NULL,
    `two_factor_backup_codes` TEXT DEFAULT NULL,
    
    -- Tokens
    `verification_token` VARCHAR(100) DEFAULT NULL,
    `verification_expires` DATETIME DEFAULT NULL,
    `reset_token` VARCHAR(100) DEFAULT NULL,
    `reset_expires` DATETIME DEFAULT NULL,
    `access_token` TEXT DEFAULT NULL,
    `refresh_token` TEXT DEFAULT NULL,
    `token_expires` DATETIME DEFAULT NULL,
    
    -- Préférences
    `language` VARCHAR(10) DEFAULT 'fr',
    `timezone` VARCHAR(50) DEFAULT 'Europe/Paris',
    `theme` ENUM('light', 'dark', 'auto') DEFAULT 'light',
    `notifications` JSON DEFAULT NULL,
    
    -- Statistiques
    `login_count` INT UNSIGNED DEFAULT 0,
    `failed_login_attempts` INT UNSIGNED DEFAULT 0,
    `last_login_ip` VARCHAR(45) DEFAULT NULL,
    `last_login_at` DATETIME DEFAULT NULL,
    `last_activity` DATETIME DEFAULT NULL,
    `last_password_change` DATETIME DEFAULT NULL,
    
    -- Métadonnées
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    `deleted_at` DATETIME DEFAULT NULL,
    
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_username` (`username`),
    UNIQUE KEY `uq_email` (`email`),
    UNIQUE KEY `uq_provider_id` (`provider`, `provider_id`),
    
    INDEX `idx_email` (`email`),
    INDEX `idx_username` (`username`),
    INDEX `idx_provider` (`provider`),
    INDEX `idx_role` (`role`),
    INDEX `idx_is_active` (`is_active`),
    INDEX `idx_created_at` (`created_at`),
    INDEX `idx_last_login` (`last_login_at`),
    INDEX `idx_verification_token` (`verification_token`),
    INDEX `idx_reset_token` (`reset_token`),
    FULLTEXT INDEX `idx_search` (`username`, `email`, `first_name`, `last_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: user_sessions
-- Stocke les sessions utilisateur actives
-- ============================================
CREATE TABLE `user_sessions` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    
    -- Informations de session
    `session_token` VARCHAR(255) NOT NULL,
    `session_id` VARCHAR(128) NOT NULL,
    
    -- Informations de l'appareil
    `user_agent` TEXT,
    `device_type` ENUM('desktop', 'mobile', 'tablet', 'bot', 'other') DEFAULT 'other',
    `device_name` VARCHAR(100) DEFAULT NULL,
    `platform` VARCHAR(50) DEFAULT NULL,
    `browser` VARCHAR(50) DEFAULT NULL,
    `browser_version` VARCHAR(30) DEFAULT NULL,
    
    -- Localisation
    `ip_address` VARCHAR(45) NOT NULL,
    `country` VARCHAR(100) DEFAULT NULL,
    `city` VARCHAR(100) DEFAULT NULL,
    `latitude` DECIMAL(10, 8) DEFAULT NULL,
    `longitude` DECIMAL(11, 8) DEFAULT NULL,
    
    -- Statut et sécurité
    `is_current` BOOLEAN DEFAULT FALSE,
    `is_remembered` BOOLEAN DEFAULT FALSE,
    `is_secure` BOOLEAN DEFAULT FALSE,
    `is_mobile` BOOLEAN DEFAULT FALSE,
    
    -- Durées
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `last_activity` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    `expires_at` DATETIME NOT NULL,
    `logged_out_at` DATETIME DEFAULT NULL,
    
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_session_token` (`session_token`),
    UNIQUE KEY `uq_session_id` (`session_id`),
    
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_expires_at` (`expires_at`),
    INDEX `idx_is_current` (`is_current`),
    INDEX `idx_ip_address` (`ip_address`),
    INDEX `idx_created_at` (`created_at`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: login_attempts
-- Journal des tentatives de connexion (anti-bruteforce)
-- ============================================
CREATE TABLE `login_attempts` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    
    -- Identification
    `email` VARCHAR(100) NOT NULL,
    `username` VARCHAR(50) DEFAULT NULL,
    
    -- Contexte de la tentative
    `ip_address` VARCHAR(45) NOT NULL,
    `user_agent` TEXT,
    `country` VARCHAR(100) DEFAULT NULL,
    `city` VARCHAR(100) DEFAULT NULL,
    
    -- Résultat
    `success` BOOLEAN DEFAULT FALSE,
    `failure_reason` ENUM('wrong_password', 'user_not_found', 'account_locked', 'account_inactive', 'email_not_verified', 'other') DEFAULT NULL,
    
    -- Métadonnées
    `attempted_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    PRIMARY KEY (`id`),
    
    INDEX `idx_email` (`email`),
    INDEX `idx_ip_address` (`ip_address`),
    INDEX `idx_success` (`success`),
    INDEX `idx_attempted_at` (`attempted_at`),
    INDEX `idx_email_ip_date` (`email`, `ip_address`, `attempted_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: password_resets
-- Demandes de réinitialisation de mot de passe
-- ============================================
CREATE TABLE `password_resets` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    
    -- Tokens
    `reset_token` VARCHAR(100) NOT NULL,
    `reset_code` VARCHAR(10) DEFAULT NULL, -- Code à 6 chiffres
    
    -- Validation
    `is_used` BOOLEAN DEFAULT FALSE,
    `used_at` DATETIME DEFAULT NULL,
    
    -- Sécurité
    `ip_address` VARCHAR(45) DEFAULT NULL,
    `user_agent` TEXT,
    
    -- Durées
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `expires_at` DATETIME NOT NULL,
    
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_reset_token` (`reset_token`),
    
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_reset_token` (`reset_token`),
    INDEX `idx_expires_at` (`expires_at`),
    INDEX `idx_is_used` (`is_used`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: email_verifications
-- Vérifications d'email (séparé pour plus de flexibilité)
-- ============================================
CREATE TABLE `email_verifications` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    `new_email` VARCHAR(100) DEFAULT NULL,
    
    -- Tokens
    `verification_token` VARCHAR(100) NOT NULL,
    `verification_code` VARCHAR(10) DEFAULT NULL, -- Code à 6 chiffres
    
    -- Validation
    `is_verified` BOOLEAN DEFAULT FALSE,
    `verified_at` DATETIME DEFAULT NULL,
    
    -- Sécurité
    `ip_address` VARCHAR(45) DEFAULT NULL,
    `user_agent` TEXT,
    
    -- Durées
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `expires_at` DATETIME NOT NULL,
    
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_verification_token` (`verification_token`),
    
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_verification_token` (`verification_token`),
    INDEX `idx_expires_at` (`expires_at`),
    INDEX `idx_is_verified` (`is_verified`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: remember_tokens
-- Tokens "Se souvenir de moi"
-- ============================================
CREATE TABLE `remember_tokens` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    
    -- Token
    `token` VARCHAR(255) NOT NULL,
    
    -- Informations de l'appareil
    `user_agent_hash` VARCHAR(64) NOT NULL, -- Hash de l'user-agent pour identification
    `device_info` VARCHAR(255) DEFAULT NULL,
    
    -- Localisation
    `ip_address` VARCHAR(45) DEFAULT NULL,
    
    -- Durées
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `last_used` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    `expires_at` DATETIME NOT NULL,
    
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_token` (`token`),
    
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_token` (`token`),
    INDEX `idx_expires_at` (`expires_at`),
    INDEX `idx_user_agent_hash` (`user_agent_hash`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: oauth_connections
-- Connexions OAuth multiples par utilisateur
-- ============================================
CREATE TABLE `oauth_connections` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    
    -- Fournisseur OAuth
    `provider` ENUM('google', 'facebook', 'microsoft', 'github', 'twitter', 'linkedin', 'apple') NOT NULL,
    `provider_id` VARCHAR(255) NOT NULL,
    `provider_email` VARCHAR(100) DEFAULT NULL,
    
    -- Tokens OAuth
    `access_token` TEXT DEFAULT NULL,
    `refresh_token` TEXT DEFAULT NULL,
    `token_expires` DATETIME DEFAULT NULL,
    `scope` TEXT DEFAULT NULL,
    
    -- Données du profil OAuth
    `profile_data` JSON DEFAULT NULL,
    
    -- Statut
    `is_primary` BOOLEAN DEFAULT FALSE,
    `is_active` BOOLEAN DEFAULT TRUE,
    
    -- Métadonnées
    `connected_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `last_used` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    `revoked_at` DATETIME DEFAULT NULL,
    
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_provider_user` (`provider`, `provider_id`),
    UNIQUE KEY `uq_user_provider` (`user_id`, `provider`),
    
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_provider` (`provider`),
    INDEX `idx_provider_id` (`provider_id`),
    INDEX `idx_is_active` (`is_active`),
    INDEX `idx_connected_at` (`connected_at`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: audit_logs
-- Journal d'audit pour la sécurité
-- ============================================
CREATE TABLE `audit_logs` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED DEFAULT NULL, -- NULL pour actions anonymes
    
    -- Action effectuée
    `action_type` VARCHAR(50) NOT NULL,
    `action` VARCHAR(100) NOT NULL,
    `description` TEXT DEFAULT NULL,
    
    -- Données de l'action
    `old_data` JSON DEFAULT NULL,
    `new_data` JSON DEFAULT NULL,
    `changes` JSON DEFAULT NULL,
    
    -- Contexte
    `ip_address` VARCHAR(45) NOT NULL,
    `user_agent` TEXT,
    `url` VARCHAR(500) DEFAULT NULL,
    `method` VARCHAR(10) DEFAULT NULL,
    
    -- Référence
    `entity_type` VARCHAR(50) DEFAULT NULL,
    `entity_id` INT UNSIGNED DEFAULT NULL,
    
    -- Métadonnées
    `performed_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    PRIMARY KEY (`id`),
    
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_action_type` (`action_type`),
    INDEX `idx_action` (`action`),
    INDEX `idx_ip_address` (`ip_address`),
    INDEX `idx_performed_at` (`performed_at`),
    INDEX `idx_entity` (`entity_type`, `entity_id`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE SET NULL
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: user_permissions
-- Permissions des utilisateurs
-- ============================================
CREATE TABLE `user_permissions` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    
    -- Permissions spécifiques
    `permission` VARCHAR(100) NOT NULL,
    `is_allowed` BOOLEAN DEFAULT TRUE,
    
    -- Métadonnées
    `granted_by` INT UNSIGNED DEFAULT NULL,
    `granted_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `expires_at` DATETIME DEFAULT NULL,
    `revoked_at` DATETIME DEFAULT NULL,
    `revoke_reason` TEXT DEFAULT NULL,
    
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_user_permission` (`user_id`, `permission`),
    
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_permission` (`permission`),
    INDEX `idx_is_allowed` (`is_allowed`),
    INDEX `idx_expires_at` (`expires_at`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE CASCADE
        ON UPDATE CASCADE,
    FOREIGN KEY (`granted_by`) 
        REFERENCES `users`(`id`) 
        ON DELETE SET NULL
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: user_devices
-- Appareils enregistrés par l'utilisateur
-- ============================================
CREATE TABLE `user_devices` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    
    -- Identification de l'appareil
    `device_id` VARCHAR(255) NOT NULL,
    `device_name` VARCHAR(100) DEFAULT NULL,
    `device_type` ENUM('desktop', 'laptop', 'tablet', 'phone', 'other') DEFAULT 'other',
    `device_model` VARCHAR(100) DEFAULT NULL,
    `device_os` VARCHAR(50) DEFAULT NULL,
    `device_browser` VARCHAR(50) DEFAULT NULL,
    
    -- Sécurité
    `is_trusted` BOOLEAN DEFAULT FALSE,
    `trusted_at` DATETIME DEFAULT NULL,
    `last_used` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    -- Géolocalisation
    `ip_address` VARCHAR(45) DEFAULT NULL,
    `location` VARCHAR(255) DEFAULT NULL,
    
    -- Métadonnées
    `registered_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `unregistered_at` DATETIME DEFAULT NULL,
    
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_user_device` (`user_id`, `device_id`),
    
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_device_id` (`device_id`),
    INDEX `idx_is_trusted` (`is_trusted`),
    INDEX `idx_registered_at` (`registered_at`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: user_preferences
-- Préférences utilisateur (alternative au champ JSON)
-- ============================================
CREATE TABLE `user_preferences` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    
    -- Catégorie de préférence
    `category` VARCHAR(50) NOT NULL,
    `preference_key` VARCHAR(100) NOT NULL,
    `preference_value` TEXT DEFAULT NULL,
    
    -- Métadonnées
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_user_preference` (`user_id`, `category`, `preference_key`),
    
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_category` (`category`),
    INDEX `idx_preference_key` (`preference_key`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: security_questions
-- Questions de sécurité pour récupération de compte
-- ============================================
CREATE TABLE `security_questions` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    
    -- Question et réponse
    `question` VARCHAR(255) NOT NULL,
    `answer_hash` VARCHAR(255) NOT NULL,
    
    -- Métadonnées
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    PRIMARY KEY (`id`),
    
    INDEX `idx_user_id` (`user_id`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: api_keys
-- Clés API pour intégrations tierces
-- ============================================
CREATE TABLE `api_keys` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    
    -- Clé API
    `api_key` VARCHAR(100) NOT NULL,
    `api_secret` VARCHAR(255) DEFAULT NULL,
    
    -- Informations de l'application
    `name` VARCHAR(100) NOT NULL,
    `description` TEXT DEFAULT NULL,
    `website` VARCHAR(255) DEFAULT NULL,
    
    -- Permissions
    `permissions` JSON DEFAULT NULL,
    `scopes` JSON DEFAULT NULL,
    
    -- Statut
    `is_active` BOOLEAN DEFAULT TRUE,
    `last_used` DATETIME DEFAULT NULL,
    `usage_count` INT UNSIGNED DEFAULT 0,
    
    -- Limites
    `rate_limit` INT UNSIGNED DEFAULT 1000,
    `rate_limit_period` ENUM('minute', 'hour', 'day', 'month') DEFAULT 'hour',
    
    -- Durées
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `expires_at` DATETIME DEFAULT NULL,
    `revoked_at` DATETIME DEFAULT NULL,
    
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_api_key` (`api_key`),
    
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_api_key` (`api_key`),
    INDEX `idx_is_active` (`is_active`),
    INDEX `idx_expires_at` (`expires_at`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: api_logs
-- Journal des appels API
-- ============================================
CREATE TABLE `api_logs` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `api_key_id` INT UNSIGNED DEFAULT NULL,
    `user_id` INT UNSIGNED DEFAULT NULL,
    
    -- Requête
    `endpoint` VARCHAR(255) NOT NULL,
    `method` VARCHAR(10) NOT NULL,
    `request_headers` JSON DEFAULT NULL,
    `request_body` TEXT DEFAULT NULL,
    `query_params` TEXT DEFAULT NULL,
    
    -- Réponse
    `response_code` INT NOT NULL,
    `response_body` TEXT DEFAULT NULL,
    `response_time` DECIMAL(10, 4) DEFAULT NULL, -- en millisecondes
    
    -- Contexte
    `ip_address` VARCHAR(45) NOT NULL,
    `user_agent` TEXT,
    
    -- Erreurs
    `error_message` TEXT DEFAULT NULL,
    `error_code` VARCHAR(50) DEFAULT NULL,
    
    -- Métadonnées
    `requested_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    PRIMARY KEY (`id`),
    
    INDEX `idx_api_key_id` (`api_key_id`),
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_endpoint` (`endpoint`),
    INDEX `idx_method` (`method`),
    INDEX `idx_response_code` (`response_code`),
    INDEX `idx_requested_at` (`requested_at`),
    FOREIGN KEY (`api_key_id`) 
        REFERENCES `api_keys`(`id`) 
        ON DELETE SET NULL
        ON UPDATE CASCADE,
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE SET NULL
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: notifications
-- Notifications utilisateur
-- ============================================
CREATE TABLE `notifications` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    
    -- Contenu de la notification
    `type` VARCHAR(50) NOT NULL,
    `title` VARCHAR(255) NOT NULL,
    `message` TEXT NOT NULL,
    `data` JSON DEFAULT NULL,
    
    -- Actions
    `action_url` VARCHAR(500) DEFAULT NULL,
    `action_label` VARCHAR(50) DEFAULT NULL,
    
    -- Statut
    `is_read` BOOLEAN DEFAULT FALSE,
    `read_at` DATETIME DEFAULT NULL,
    
    -- Expiration
    `expires_at` DATETIME DEFAULT NULL,
    
    -- Métadonnées
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    PRIMARY KEY (`id`),
    
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_type` (`type`),
    INDEX `idx_is_read` (`is_read`),
    INDEX `idx_created_at` (`created_at`),
    INDEX `idx_expires_at` (`expires_at`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: user_activity
-- Journal d'activité utilisateur
-- ============================================
CREATE TABLE `user_activity` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    
    -- Activité
    `activity_type` VARCHAR(50) NOT NULL,
    `activity` VARCHAR(100) NOT NULL,
    `description` TEXT DEFAULT NULL,
    
    -- Localisation
    `ip_address` VARCHAR(45) DEFAULT NULL,
    `location` VARCHAR(255) DEFAULT NULL,
    
    -- Référence
    `entity_type` VARCHAR(50) DEFAULT NULL,
    `entity_id` INT UNSIGNED DEFAULT NULL,
    
    -- Métadonnées
    `performed_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    PRIMARY KEY (`id`),
    
    INDEX `idx_user_id` (`user_id`),
    INDEX `idx_activity_type` (`activity_type`),
    INDEX `idx_performed_at` (`performed_at`),
    INDEX `idx_entity` (`entity_type`, `entity_id`),
    FOREIGN KEY (`user_id`) 
        REFERENCES `users`(`id`) 
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: blocked_ips
-- IPs bloquées (protection anti-bruteforce)
-- ============================================
CREATE TABLE `blocked_ips` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `ip_address` VARCHAR(45) NOT NULL,
    
    -- Raison du blocage
    `reason` ENUM('too_many_failed_logins', 'spam', 'malicious_activity', 'other') NOT NULL,
    `description` TEXT DEFAULT NULL,
    
    -- Métadonnées
    `blocked_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `blocked_until` DATETIME DEFAULT NULL,
    `unblocked_at` DATETIME DEFAULT NULL,
    `unblock_reason` TEXT DEFAULT NULL,
    
    -- Statistiques
    `attempts_count` INT UNSIGNED DEFAULT 1,
    
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_ip_address` (`ip_address`),
    
    INDEX `idx_ip_address` (`ip_address`),
    INDEX `idx_blocked_until` (`blocked_until`),
    INDEX `idx_blocked_at` (`blocked_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TABLE: country_codes
-- Codes pays pour la géolocalisation
-- ============================================
CREATE TABLE `country_codes` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `country_code` VARCHAR(2) NOT NULL,
    `country_name` VARCHAR(100) NOT NULL,
    `continent` VARCHAR(50) DEFAULT NULL,
    `phone_code` VARCHAR(10) DEFAULT NULL,
    `currency_code` VARCHAR(3) DEFAULT NULL,
    `language_code` VARCHAR(10) DEFAULT NULL,
    
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_country_code` (`country_code`),
    
    INDEX `idx_country_name` (`country_name`),
    INDEX `idx_continent` (`continent`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- TRIGGERS
-- ============================================

-- Trigger pour mettre à jour last_password_change
DELIMITER $$
CREATE TRIGGER `trg_users_password_change`
BEFORE UPDATE ON `users`
FOR EACH ROW
BEGIN
    IF NEW.`password_hash` <> OLD.`password_hash` AND NEW.`password_hash` IS NOT NULL THEN
        SET NEW.`last_password_change` = NOW();
        SET NEW.`failed_login_attempts` = 0;
    END IF;
END$$
DELIMITER ;

-- Trigger pour mettre à jour last_activity
DELIMITER $$
CREATE TRIGGER `trg_user_sessions_activity`
BEFORE UPDATE ON `user_sessions`
FOR EACH ROREACH ROW
BEGIN
    IF NEW.`is_current` = TRUE THEN
        -- Mettre à jour l'activité de l'utilisateur
        UPDATE `users` 
        SET `last_activity` = NOW() 
        WHERE `id` = NEW.`user_id`;
    END IF;
END$$
DELIMITER ;

-- Trigger pour créer un log d'audit lors de la modification d'utilisateur
DELIMITER $$
CREATE TRIGGER `trg_users_audit_update`
AFTER UPDATE ON `users`
FOR EACH ROW
BEGIN
    INSERT INTO `audit_logs` (
        `user_id`,
        `action_type`,
        `action`,
        `description`,
        `old_data`,
        `new_data`,
        `changes`,
        `ip_address`,
        `user_agent`,
        `entity_type`,
        `entity_id`
    )
    VALUES (
        NEW.`id`,
        'UPDATE',
        'USER_UPDATED',
        CONCAT('User ', NEW.`username`, ' updated their profile'),
        JSON_OBJECT(
            'username', OLD.`username`,
            'email', OLD.`email`,
            'first_name', OLD.`first_name`,
            'last_name', OLD.`last_name`,
            'role', OLD.`role`,
            'is_active', OLD.`is_active`
        ),
        JSON_OBJECT(
            'username', NEW.`username`,
            'email', NEW.`email`,
            'first_name', NEW.`first_name`,
            'last_name', NEW.`last_name`,
            'role', NEW.`role`,
            'is_active', NEW.`is_active`
        ),
        JSON_OBJECT(
            'username_changed', IF(OLD.`username` <> NEW.`username`, TRUE, FALSE),
            'email_changed', IF(OLD.`email` <> NEW.`email`, TRUE, FALSE),
            'name_changed', IF(OLD.`first_name` <> NEW.`first_name` OR OLD.`last_name` <> NEW.`last_name`, TRUE, FALSE)
        ),
        NULL, -- IP address (à remplir par l'application)
        NULL, -- User agent (à remplir par l'application)
        'user',
        NEW.`id`
    );
END$$
DELIMITER ;

-- ============================================
-- VUES
-- ============================================

-- Vue pour les statistiques utilisateur
CREATE VIEW `v_user_stats` AS
SELECT 
    u.`id`,
    u.`username`,
    u.`email`,
    u.`role`,
    u.`created_at`,
    u.`last_login_at`,
    
    -- Statistiques de connexion
    (SELECT COUNT(*) FROM `user_sessions` s WHERE s.`user_id` = u.`id`) as `total_sessions`,
    (SELECT COUNT(*) FROM `login_attempts` la WHERE la.`email` = u.`email` AND la.`success` = 1) as `successful_logins`,
    (SELECT COUNT(*) FROM `login_attempts` la WHERE la.`email` = u.`email` AND la.`success` = 0) as `failed_logins`,
    
    -- Connexions OAuth
    (SELECT GROUP_CONCAT(o.`provider`) FROM `oauth_connections` o WHERE o.`user_id` = u.`id` AND o.`is_active` = 1) as `oauth_providers`,
    
    -- Activité récente
    (SELECT MAX(`last_activity`) FROM `user_sessions` s WHERE s.`user_id` = u.`id`) as `last_session_activity`,
    
    -- Appareils
    (SELECT COUNT(*) FROM `user_devices` d WHERE d.`user_id` = u.`id` AND d.`unregistered_at` IS NULL) as `registered_devices`
    
FROM `users` u
WHERE u.`deleted_at` IS NULL;

-- Vue pour les sessions actives
CREATE VIEW `v_active_sessions` AS
SELECT 
    s.*,
    u.`username`,
    u.`email`,
    u.`role`,
    TIMESTAMPDIFF(MINUTE, s.`last_activity`, NOW()) as `minutes_inactive`
FROM `user_sessions` s
INNER JOIN `users` u ON s.`user_id` = u.`id`
WHERE s.`expires_at` > NOW()
AND s.`logged_out_at` IS NULL
AND u.`deleted_at` IS NULL;

-- Vue pour les tentatives de connexion suspectes
CREATE VIEW `v_suspicious_logins` AS
SELECT 
    la.*,
    (SELECT COUNT(*) FROM `login_attempts` la2 
     WHERE la2.`ip_address` = la.`ip_address` 
     AND la2.`attempted_at` >= DATE_SUB(NOW(), INTERVAL 1 HOUR)
     AND la2.`success` = 0) as `failed_attempts_last_hour`,
    
    (SELECT COUNT(DISTINCT la2.`email`) FROM `login_attempts` la2 
     WHERE la2.`ip_address` = la.`ip_address` 
     AND la2.`attempted_at` >= DATE_SUB(NOW(), INTERVAL 1 HOUR)) as `unique_emails_last_hour`
FROM `login_attempts` la
WHERE la.`success` = 0
AND la.`attempted_at` >= DATE_SUB(NOW(), INTERVAL 24 HOUR);

-- ============================================
-- DONNÉES INITIALES
-- ============================================

-- Insérer un utilisateur admin par défaut
INSERT INTO `users` (
    `username`,
    `email`,
    `password_hash`,
    `first_name`,
    `last_name`,
    `role`,
    `is_verified`,
    `email_verified`,
    `two_factor_enabled`,
    `created_at`,
    `updated_at`
) VALUES (
    'admin',
    'admin@example.com',
    -- Mot de passe: Admin123! (à changer après la première connexion)
    '$2y$12$YOUR_HASHED_PASSWORD_HERE', -- Remplacez par un hash généré avec password_hash()
    'Administrateur',
    'Système',
    'super_admin',
    TRUE,
    TRUE,
    FALSE,
    NOW(),
    NOW()
);

-- Insérer des codes pays
INSERT INTO `country_codes` (`country_code`, `country_name`, `continent`, `phone_code`, `currency_code`, `language_code`) VALUES
('FR', 'France', 'Europe', '+33', 'EUR', 'fr'),
('US', 'United States', 'North America', '+1', 'USD', 'en'),
('GB', 'United Kingdom', 'Europe', '+44', 'GBP', 'en'),
('DE', 'Germany', 'Europe', '+49', 'EUR', 'de'),
('ES', 'Spain', 'Europe', '+34', 'EUR', 'es'),
('IT', 'Italy', 'Europe', '+39', 'EUR', 'it'),
('CA', 'Canada', 'North America', '+1', 'CAD', 'en'),
('JP', 'Japan', 'Asia', '+81', 'JPY', 'ja'),
('CN', 'China', 'Asia', '+86', 'CNY', 'zh'),
('BR', 'Brazil', 'South America', '+55', 'BRL', 'pt');

-- ============================================
-- FONCTIONS STOCKÉES
-- ============================================

-- Fonction pour vérifier si un utilisateur a une permission
DELIMITER $$
CREATE FUNCTION `fn_has_permission`(
    p_user_id INT UNSIGNED,
    p_permission VARCHAR(100)
) RETURNS BOOLEAN
READS SQL DATA
BEGIN
    DECLARE v_has_permission BOOLEAN DEFAULT FALSE;
    DECLARE v_user_role VARCHAR(20);
    
    -- Récupérer le rôle de l'utilisateur
    SELECT `role` INTO v_user_role 
    FROM `users` 
    WHERE `id` = p_user_id 
    AND `deleted_at` IS NULL;
    
    -- Vérifier les permissions basées sur le rôle
    CASE v_user_role
        WHEN 'super_admin' THEN
            SET v_has_permission = TRUE;
        WHEN 'admin' THEN
            IF p_permission NOT LIKE 'system:%' THEN
                SET v_has_permission = TRUE;
            END IF;
        WHEN 'moderator' THEN
            IF p_permission LIKE 'content:%' OR p_permission LIKE 'user:read%' THEN
                SET v_has_permission = TRUE;
            END IF;
        ELSE
            -- Vérifier les permissions spécifiques
            SELECT EXISTS(
                SELECT 1 FROM `user_permissions` up
                WHERE up.`user_id` = p_user_id
                AND up.`permission` = p_permission
                AND up.`is_allowed` = TRUE
                AND (up.`expires_at` IS NULL OR up.`expires_at` > NOW())
                AND up.`revoked_at` IS NULL
            ) INTO v_has_permission;
    END CASE;
    
    RETURN v_has_permission;
END$$
DELIMITER ;

-- Fonction pour compter les utilisateurs actifs par période
DELIMITER $$
CREATE FUNCTION `fn_count_active_users`(
    p_days INT
) RETURNS INT
READS SQL DATA
BEGIN
    DECLARE v_count INT;
    
    SELECT COUNT(DISTINCT `user_id`) INTO v_count
    FROM `user_sessions`
    WHERE `created_at` >= DATE_SUB(NOW(), INTERVAL p_days DAY)
    AND `expires_at` > NOW()
    AND `logged_out_at` IS NULL;
    
    RETURN v_count;
END$$
DELIMITER ;

-- ============================================
-- PROCÉDURES STOCKÉES
-- ============================================

-- Procédure pour nettoyer les sessions expirées
DELIMITER $$
CREATE PROCEDURE `sp_cleanup_expired_sessions`()
BEGIN
    -- Marquer les sessions expirées comme déconnectées
    UPDATE `user_sessions`
    SET `logged_out_at` = NOW(),
        `is_current` = FALSE
    WHERE `expires_at` <= NOW()
    AND `logged_out_at` IS NULL;
    
    -- Supprimer les sessions expirées depuis plus de 7 jours
    DELETE FROM `user_sessions`
    WHERE `expires_at` <= DATE_SUB(NOW(), INTERVAL 7 DAY);
    
    SELECT ROW_COUNT() as `sessions_cleaned`;
END$$
DELIMITER ;

-- Procédure pour nettoyer les tokens expirés
DELIMITER $$
CREATE PROCEDURE `sp_cleanup_expired_tokens`()
BEGIN
    -- Tokens de réinitialisation expirés
    DELETE FROM `password_resets`
    WHERE `expires_at` <= NOW()
    AND `is_used` = FALSE;
    
    -- Vérifications d'email expirées
    DELETE FROM `email_verifications`
    WHERE `expires_at` <= NOW()
    AND `is_verified` = FALSE;
    
    -- Tokens "se souvenir de moi" expirés
    DELETE FROM `remember_tokens`
    WHERE `expires_at` <= NOW();
    
    SELECT 
        (SELECT ROW_COUNT() FROM `password_resets`) as `password_resets_cleaned`,
        (SELECT ROW_COUNT() FROM `email_verifications`) as `email_verifications_cleaned`,
        (SELECT ROW_COUNT() FROM `remember_tokens`) as `remember_tokens_cleaned`;
END$$
DELIMITER ;

-- Procédure pour archiver les logs anciens
DELIMITER $$
CREATE PROCEDURE `sp_archive_old_logs`(IN p_days_to_keep INT)
BEGIN
    -- Créer une table d'archive si elle n'existe pas
    CREATE TABLE IF NOT EXISTS `audit_logs_archive` LIKE `audit_logs`;
    CREATE TABLE IF NOT EXISTS `api_logs_archive` LIKE `api_logs`;
    CREATE TABLE IF NOT EXISTS `login_attempts_archive` LIKE `login_attempts`;
    
    -- Archiver les logs d'audit
    INSERT INTO `audit_logs_archive`
    SELECT * FROM `audit_logs`
    WHERE `performed_at` < DATE_SUB(NOW(), INTERVAL p_days_to_keep DAY);
    
    DELETE FROM `audit_logs`
    WHERE `performed_at` < DATE_SUB(NOW(), INTERVAL p_days_to_keep DAY);
    
    -- Archiver les logs API
    INSERT INTO `api_logs_archive`
    SELECT * FROM `api_logs`
    WHERE `requested_at` < DATE_SUB(NOW(), INTERVAL p_days_to_keep DAY);
    
    DELETE FROM `api_logs`
    WHERE `requested_at` < DATE_SUB(NOW(), INTERVAL p_days_to_keep DAY);
    
    -- Archiver les tentatives de connexion
    INSERT INTO `login_attempts_archive`
    SELECT * FROM `login_attempts`
    WHERE `attempted_at` < DATE_SUB(NOW(), INTERVAL p_days_to_keep DAY);
    
    DELETE FROM `login_attempts`
    WHERE `attempted_at` < DATE_SUB(NOW(), INTERVAL p_days_to_keep DAY);
    
    SELECT 
        (SELECT ROW_COUNT() FROM `audit_logs`) as `audit_logs_archived`,
        (SELECT ROW_COUNT() FROM `api_logs`) as `api_logs_archived`,
        (SELECT ROW_COUNT() FROM `login_attempts`) as `login_attempts_archived`;
END$$
DELIMITER ;

-- ============================================
-- ÉVÉNEMENTS
-- ============================================

-- Événement pour le nettoyage automatique
DELIMITER $$
CREATE EVENT `ev_daily_cleanup`
ON SCHEDULE EVERY 1 DAY
STARTS CURRENT_TIMESTAMP
DO
BEGIN
    -- Nettoyer les sessions expirées
    CALL `sp_cleanup_expired_sessions`();
    
    -- Nettoyer les tokens expirés
    CALL `sp_cleanup_expired_tokens`();
    
    -- Nettoyer les notifications expirées
    DELETE FROM `notifications`
    WHERE `expires_at` <= NOW()
    AND `is_read` = TRUE;
    
    -- Nettoyer les logs temporaires
    DELETE FROM `user_activity`
    WHERE `performed_at` < DATE_SUB(NOW(), INTERVAL 30 DAY);
END$$
DELIMITER ;

-- Événement pour archiver les logs mensuellement
DELIMITER $$
CREATE EVENT `ev_monthly_archive`
ON SCHEDULE EVERY 1 MONTH
STARTS CURRENT_TIMESTAMP
DO
BEGIN
    -- Archiver les logs de plus de 90 jours
    CALL `sp_archive_old_logs`(90);
END$$
DELIMITER ;

-- ============================================
-- INDEXES SUPPLÉMENTAIRES POUR LES PERFORMANCES
-- ============================================

-- Index composite pour les recherches fréquentes
CREATE INDEX `idx_users_name_search` ON `users` (`first_name`, `last_name`);
CREATE INDEX `idx_users_activity` ON `users` (`last_activity`, `is_active`);
CREATE INDEX `idx_sessions_user_activity` ON `user_sessions` (`user_id`, `last_activity`);

-- Index pour les requêtes de reporting
CREATE INDEX `idx_login_attempts_date` ON `login_attempts` (`attempted_at`, `success`);
CREATE INDEX `idx_audit_logs_user_date` ON `audit_logs` (`user_id`, `performed_at`);
CREATE INDEX `idx_notifications_user_read` ON `notifications` (`user_id`, `is_read`, `created_at`);

-- ============================================
-- COMMENTAIRES DES TABLES
-- ============================================
ALTER TABLE `users` 
COMMENT 'Table des utilisateurs du système d''authentification';

ALTER TABLE `user_sessions` 
COMMENT 'Sessions utilisateur actives avec informations de géolocalisation';

ALTER TABLE `login_attempts` 
COMMENT 'Journal des tentatives de connexion pour la détection d''attaques';

ALTER TABLE `password_resets` 
COMMENT 'Demandes de réinitialisation de mot de passe';

ALTER TABLE `oauth_connections` 
COMMENT 'Connexions OAuth multiples par utilisateur';

ALTER TABLE `audit_logs` 
COMMENT 'Journal d''audit pour la traçabilité des actions';

-- ============================================
-- FIN DU SCRIPT
-- ============================================

-- Afficher un message de confirmation
SELECT 'Base de données auth_system créée avec succès !' as `message`;

-- Afficher les statistiques de création
SELECT 
    TABLE_NAME,
    TABLE_ROWS as `rows`,
    DATA_LENGTH as `data_size`,
    INDEX_LENGTH as `index_size`,
    ROUND((DATA_LENGTH + INDEX_LENGTH) / 1024 / 1024, 2) as `total_size_mb`
FROM information_schema.TABLES 
WHERE TABLE_SCHEMA = 'auth_system'
ORDER BY TABLE_NAME;
