-- migration.sql - Pour mettre à jour une base existante

-- Ajouter de nouvelles colonnes à la table users
ALTER TABLE `users`
ADD COLUMN IF NOT EXISTS `phone` VARCHAR(20) DEFAULT NULL AFTER `last_name`,
ADD COLUMN IF NOT EXISTS `bio` TEXT DEFAULT NULL AFTER `phone`,
ADD COLUMN IF NOT EXISTS `country` VARCHAR(100) DEFAULT NULL AFTER `bio`,
ADD COLUMN IF NOT EXISTS `language` VARCHAR(10) DEFAULT 'fr' AFTER `country`,
ADD COLUMN IF NOT EXISTS `theme` ENUM('light', 'dark', 'auto') DEFAULT 'light' AFTER `language`,
ADD COLUMN IF NOT EXISTS `two_factor_enabled` BOOLEAN DEFAULT FALSE AFTER `theme`,
ADD COLUMN IF NOT EXISTS `last_activity` DATETIME DEFAULT NULL AFTER `last_login`,
ADD COLUMN IF NOT EXISTS `login_count` INT UNSIGNED DEFAULT 0 AFTER `last_activity`,
ADD COLUMN IF NOT EXISTS `failed_login_attempts` INT UNSIGNED DEFAULT 0 AFTER `login_count`;

-- Créer la table oauth_connections si elle n'existe pas
CREATE TABLE IF NOT EXISTS `oauth_connections` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT UNSIGNED NOT NULL,
    `provider` ENUM('google', 'facebook', 'microsoft') NOT NULL,
    `provider_id` VARCHAR(255) NOT NULL,
    `access_token` TEXT DEFAULT NULL,
    `refresh_token` TEXT DEFAULT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_provider_user` (`provider`, `provider_id`),
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Migrer les données OAuth existantes de users vers oauth_connections
INSERT INTO `oauth_connections` (`user_id`, `provider`, `provider_id`, `created_at`)
SELECT `id`, `provider`, `provider_id`, `created_at`
FROM `users`
WHERE `provider` != 'local'
AND `provider_id` IS NOT NULL
ON DUPLICATE KEY UPDATE `updated_at` = CURRENT_TIMESTAMP;

SELECT 'Migration terminée avec succès !' as message;
