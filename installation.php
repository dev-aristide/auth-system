<?php
// installation.php
error_reporting(E_ALL);
ini_set('display_errors', 1);

// Désactiver l'accès si déjà installé
if (file_exists('config.installed')) {
    header('HTTP/1.1 403 Forbidden');
    die('Le système est déjà installé. Supprimez le fichier config.installed pour réinstaller.');
}

// Vérifier les prérequis
$errors = [];
$warnings = [];
$success = [];

// Vérifier la version de PHP
if (version_compare(PHP_VERSION, '7.4.0', '<')) {
    $errors[] = "PHP 7.4 ou supérieur est requis (version actuelle: " . PHP_VERSION . ")";
}

// Vérifier les extensions requises
$requiredExtensions = [
    'pdo_mysql' => 'PDO MySQL',
    'mbstring' => 'Multibyte String',
    'openssl' => 'OpenSSL',
    'json' => 'JSON',
    'session' => 'Session',
    'curl' => 'cURL (pour OAuth)',
    'gd' => 'GD (pour le traitement des images)',
    'fileinfo' => 'Fileinfo'
];

foreach ($requiredExtensions as $ext => $name) {
    if (!extension_loaded($ext)) {
        if (in_array($ext, ['curl', 'gd'])) {
            $warnings[] = "Extension $name ($ext) recommandée mais non installée";
        } else {
            $errors[] = "Extension $name ($ext) requise mais non installée";
        }
    }
}

// Vérifier les permissions des dossiers
$writableDirs = [
    '.' => 'Racine du projet',
    'uploads' => 'Dossier uploads',
    'uploads/avatars' => 'Dossier avatars',
    'logs' => 'Dossier logs',
    'cache' => 'Dossier cache'
];

foreach ($writableDirs as $dir => $desc) {
    if (!is_writable($dir)) {
        $errors[] = "Le dossier '$desc' doit être accessible en écriture";
    }
}

// Vérifier si .env existe
if (!file_exists('.env')) {
    $warnings[] = "Le fichier .env n'existe pas. Il sera créé pendant l'installation.";
}

// Traitement du formulaire d'installation
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $step = $_POST['step'] ?? 'database';
    
    switch ($step) {
        case 'database':
            // Configuration de la base de données
            $dbHost = $_POST['db_host'] ?? 'localhost';
            $dbName = $_POST['db_name'] ?? 'auth_system';
            $dbUser = $_POST['db_user'] ?? 'root';
            $dbPass = $_POST['db_pass'] ?? '';
            $dbPrefix = $_POST['db_prefix'] ?? '';
            
            try {
                // Tester la connexion
                $dsn = "mysql:host=$dbHost;charset=utf8mb4";
                $pdo = new PDO($dsn, $dbUser, $dbPass);
                $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
                
                // Vérifier si la base existe, sinon la créer
                $pdo->exec("CREATE DATABASE IF NOT EXISTS `$dbName` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
                $pdo->exec("USE `$dbName`");
                
                $success[] = "Connexion à la base de données réussie";
                
                // Sauvegarder les informations de la base
                $_SESSION['install_db'] = [
                    'host' => $dbHost,
                    'name' => $dbName,
                    'user' => $dbUser,
                    'pass' => $dbPass,
                    'prefix' => $dbPrefix
                ];
                
            } catch (PDOException $e) {
                $errors[] = "Erreur de connexion à la base de données: " . $e->getMessage();
            }
            break;
            
        case 'tables':
            // Création des tables
            try {
                $dbConfig = $_SESSION['install_db'];
                $dsn = "mysql:host={$dbConfig['host']};dbname={$dbConfig['name']};charset=utf8mb4";
                $pdo = new PDO($dsn, $dbConfig['user'], $dbConfig['pass']);
                $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
                
                $prefix = $dbConfig['prefix'];
                
                // Table des utilisateurs
                $pdo->exec("
                    CREATE TABLE IF NOT EXISTS `{$prefix}users` (
                        `id` int(11) NOT NULL AUTO_INCREMENT,
                        `username` varchar(50) NOT NULL,
                        `email` varchar(100) NOT NULL,
                        `password_hash` varchar(255) DEFAULT NULL,
                        `provider` enum('local','google','facebook','microsoft') DEFAULT 'local',
                        `provider_id` varchar(255) DEFAULT NULL,
                        `first_name` varchar(50) DEFAULT NULL,
                        `last_name` varchar(50) DEFAULT NULL,
                        `avatar_url` varchar(500) DEFAULT NULL,
                        `phone` varchar(20) DEFAULT NULL,
                        `location` varchar(100) DEFAULT NULL,
                        `website` varchar(255) DEFAULT NULL,
                        `bio` text DEFAULT NULL,
                        `role` enum('user','admin','moderator') DEFAULT 'user',
                        `is_active` tinyint(1) DEFAULT 1,
                        `email_verified` tinyint(1) DEFAULT 0,
                        `verification_token` varchar(100) DEFAULT NULL,
                        `verification_expires` datetime DEFAULT NULL,
                        `reset_token` varchar(100) DEFAULT NULL,
                        `reset_expires` datetime DEFAULT NULL,
                        `last_login` datetime DEFAULT NULL,
                        `last_activity` datetime DEFAULT NULL,
                        `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        `updated_at` datetime DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
                        `deleted_at` datetime DEFAULT NULL,
                        PRIMARY KEY (`id`),
                        UNIQUE KEY `username` (`username`),
                        UNIQUE KEY `email` (`email`),
                        UNIQUE KEY `provider_id` (`provider_id`),
                        KEY `is_active` (`is_active`),
                        KEY `email_verified` (`email_verified`),
                        KEY `created_at` (`created_at`)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                ");
                
                // Table des sessions
                $pdo->exec("
                    CREATE TABLE IF NOT EXISTS `{$prefix}user_sessions` (
                        `id` int(11) NOT NULL AUTO_INCREMENT,
                        `user_id` int(11) NOT NULL,
                        `session_token` varchar(255) NOT NULL,
                        `ip_address` varchar(45) NOT NULL,
                        `user_agent` text NOT NULL,
                        `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        `expires_at` datetime NOT NULL,
                        PRIMARY KEY (`id`),
                        UNIQUE KEY `session_token` (`session_token`),
                        KEY `user_id` (`user_id`),
                        KEY `expires_at` (`expires_at`),
                        CONSTRAINT `{$prefix}user_sessions_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `{$prefix}users` (`id`) ON DELETE CASCADE
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                ");
                
                // Table des tokens "se souvenir de moi"
                $pdo->exec("
                    CREATE TABLE IF NOT EXISTS `{$prefix}remember_tokens` (
                        `id` int(11) NOT NULL AUTO_INCREMENT,
                        `user_id` int(11) NOT NULL,
                        `token` varchar(255) NOT NULL,
                        `expires_at` datetime NOT NULL,
                        `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        PRIMARY KEY (`id`),
                        UNIQUE KEY `token` (`token`),
                        KEY `user_id` (`user_id`),
                        KEY `expires_at` (`expires_at`),
                        CONSTRAINT `{$prefix}remember_tokens_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `{$prefix}users` (`id`) ON DELETE CASCADE
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                ");
                
                // Table des tentatives de connexion
                $pdo->exec("
                    CREATE TABLE IF NOT EXISTS `{$prefix}login_attempts` (
                        `id` int(11) NOT NULL AUTO_INCREMENT,
                        `email` varchar(100) NOT NULL,
                        `ip_address` varchar(45) NOT NULL,
                        `user_agent` text NOT NULL,
                        `success` tinyint(1) NOT NULL,
                        `attempted_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        PRIMARY KEY (`id`),
                        KEY `email` (`email`),
                        KEY `ip_address` (`ip_address`),
                        KEY `attempted_at` (`attempted_at`)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                ");
                
                // Table des logs d'activité
                $pdo->exec("
                    CREATE TABLE IF NOT EXISTS `{$prefix}activity_logs` (
                        `id` int(11) NOT NULL AUTO_INCREMENT,
                        `user_id` int(11) DEFAULT NULL,
                        `action` varchar(50) NOT NULL,
                        `description` text NOT NULL,
                        `ip_address` varchar(45) DEFAULT NULL,
                        `user_agent` text DEFAULT NULL,
                        `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        PRIMARY KEY (`id`),
                        KEY `user_id` (`user_id`),
                        KEY `action` (`action`),
                        KEY `created_at` (`created_at`)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                ");
                
                // Table des paramètres de l'application
                $pdo->exec("
                    CREATE TABLE IF NOT EXISTS `{$prefix}settings` (
                        `id` int(11) NOT NULL AUTO_INCREMENT,
                        `key` varchar(100) NOT NULL,
                        `value` text DEFAULT NULL,
                        `type` enum('string','integer','boolean','json','array') DEFAULT 'string',
                        `description` text DEFAULT NULL,
                        `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        `updated_at` datetime DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
                        PRIMARY KEY (`id`),
                        UNIQUE KEY `key` (`key`)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                ");
                
                $success[] = "Tables créées avec succès";
                
            } catch (PDOException $e) {
                $errors[] = "Erreur lors de la création des tables: " . $e->getMessage();
            }
            break;
            
        case 'admin':
            // Création du compte administrateur
            try {
                $dbConfig = $_SESSION['install_db'];
                $dsn = "mysql:host={$dbConfig['host']};dbname={$dbConfig['name']};charset=utf8mb4";
                $pdo = new PDO($dsn, $dbConfig['user'], $dbConfig['pass']);
                $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
                
                $prefix = $dbConfig['prefix'];
                $adminEmail = $_POST['admin_email'] ?? '';
                $adminUsername = $_POST['admin_username'] ?? 'admin';
                $adminPassword = $_POST['admin_password'] ?? '';
                
                // Validation
                if (!filter_var($adminEmail, FILTER_VALIDATE_EMAIL)) {
                    $errors[] = "Adresse email administrateur invalide";
                }
                
                if (strlen($adminPassword) < 8) {
                    $errors[] = "Le mot de passe administrateur doit contenir au moins 8 caractères";
                }
                
                if (empty($errors)) {
                    // Hash du mot de passe
                    $passwordHash = password_hash($adminPassword, PASSWORD_BCRYPT, ['cost' => 12]);
                    
                    // Insérer l'administrateur
                    $stmt = $pdo->prepare("
                        INSERT INTO `{$prefix}users` 
                        (username, email, password_hash, first_name, last_name, role, email_verified, is_active, created_at) 
                        VALUES (?, ?, ?, 'Administrateur', 'Système', 'admin', 1, 1, NOW())
                    ");
                    
                    $stmt->execute([$adminUsername, $adminEmail, $passwordHash]);
                    
                    $success[] = "Compte administrateur créé avec succès";
                    
                    // Sauvegarder les informations administrateur
                    $_SESSION['install_admin'] = [
                        'email' => $adminEmail,
                        'username' => $adminUsername
                    ];
                }
                
            } catch (PDOException $e) {
                $errors[] = "Erreur lors de la création du compte administrateur: " . $e->getMessage();
            }
            break;
            
        case 'config':
            // Création du fichier de configuration
            try {
                $dbConfig = $_SESSION['install_db'];
                $adminConfig = $_SESSION['install_admin'];
                
                // Générer une clé secrète
                $secretKey = bin2hex(random_bytes(32));
                
                // Contenu du fichier .env
                $envContent = <<<ENV
# ============================================
# CONFIGURATION DE LA BASE DE DONNÉES
# ============================================
DB_HOST={$dbConfig['host']}
DB_NAME={$dbConfig['name']}
DB_USER={$dbConfig['user']}
DB_PASS={$dbConfig['pass']}
DB_PREFIX={$dbConfig['prefix']}
DB_CHARSET=utf8mb4
DB_PORT=3306

# ============================================
# CONFIGURATION DE L'APPLICATION
# ============================================
SITE_URL={$_POST['site_url']}
SITE_NAME={$_POST['site_name']}
SECRET_KEY=$secretKey
DEBUG_MODE=true
TIMEZONE=Europe/Paris
FORCE_HTTPS=false
APP_ENV=production
APP_DEBUG=false

# ============================================
# CONFIGURATION DES SESSIONS
# ============================================
SESSION_LIFETIME=1440
SESSION_ENCRYPT=true
SESSION_PATH=/
SESSION_DOMAIN=
SESSION_SECURE=false
SESSION_HTTPONLY=true
SESSION_SAMESITE=Lax

# ============================================
# CONFIGURATION OAuth GOOGLE
# ============================================
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GOOGLE_REDIRECT_URI={$_POST['site_url']}/oauth-google.php

# ============================================
# CONFIGURATION OAuth FACEBOOK
# ============================================
FACEBOOK_CLIENT_ID=
FACEBOOK_CLIENT_SECRET=
FACEBOOK_REDIRECT_URI={$_POST['site_url']}/oauth-facebook.php
FACEBOOK_API_VERSION=v18.0

# ============================================
# CONFIGURATION OAuth MICROSOFT
# ============================================
MICROSOFT_CLIENT_ID=
MICROSOFT_CLIENT_SECRET=
MICROSOFT_TENANT_ID=common
MICROSOFT_REDIRECT_URI={$_POST['site_url']}/oauth-microsoft.php

# ============================================
# CONFIGURATION EMAIL
# ============================================
MAIL_HOST=smtp.gmail.com
MAIL_PORT=587
MAIL_USERNAME=
MAIL_PASSWORD=
MAIL_ENCRYPTION=tls
MAIL_FROM_ADDRESS=noreply@example.com
MAIL_FROM_NAME={$_POST['site_name']}

# ============================================
# CONFIGURATION DE SÉCURITÉ
# ============================================
CSRF_TIMEOUT=3600
LOGIN_ATTEMPTS=5
LOGIN_LOCKOUT=900
PASSWORD_MIN_LENGTH=8
PASSWORD_REQUIRE_UPPERCASE=true
PASSWORD_REQUIRE_NUMBER=true
PASSWORD_REQUIRE_SPECIAL=true

# ============================================
# CONFIGURATION DES UPLOADS
# ============================================
UPLOAD_MAX_SIZE=5242880
UPLOAD_ALLOWED_TYPES=jpg,jpeg,png,gif,webp
UPLOAD_PATH=uploads/

# ============================================
# CONFIGURATION DU LOGGING
# ============================================
LOG_PATH=logs/
LOG_LEVEL=error
LOG_MAX_FILES=30
LOG_DATE_FORMAT=Y-m-d H:i:s

# ============================================
# CONFIGURATION DU CACHE
# ============================================
CACHE_DRIVER=file
CACHE_PATH=cache/
CACHE_DEFAULT_TTL=3600
ENV;
                
                // Écrire le fichier .env
                if (file_put_contents('.env', $envContent) === false) {
                    $errors[] = "Impossible d'écrire le fichier .env";
                } else {
                    $success[] = "Fichier .env créé avec succès";
                    
                    // Créer le fichier de marquage d'installation
                    file_put_contents('config.installed', date('Y-m-d H:i:s'));
                    
                    // Insérer les paramètres par défaut
                    $dsn = "mysql:host={$dbConfig['host']};dbname={$dbConfig['name']};charset=utf8mb4";
                    $pdo = new PDO($dsn, $dbConfig['user'], $dbConfig['pass']);
                    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
                    
                    $prefix = $dbConfig['prefix'];
                    
                    $settings = [
                        ['site_name', $_POST['site_name'], 'string', 'Nom du site'],
                        ['site_url', $_POST['site_url'], 'string', 'URL du site'],
                        ['site_description', 'Système d\'authentification PHP', 'string', 'Description du site'],
                        ['maintenance_mode', '0', 'boolean', 'Mode maintenance'],
                        ['registration_enabled', '1', 'boolean', 'Inscriptions autorisées'],
                        ['email_verification_required', '1', 'boolean', 'Vérification email requise'],
                        ['max_login_attempts', '5', 'integer', 'Tentatives de connexion max'],
                        ['login_lockout_time', '900', 'integer', 'Temps de verrouillage (secondes)'],
                        ['password_min_length', '8', 'integer', 'Longueur minimale mot de passe'],
                        ['default_user_role', 'user', 'string', 'Rôle par défaut des nouveaux utilisateurs']
                    ];
                    
                    foreach ($settings as $setting) {
                        $stmt = $pdo->prepare("
                            INSERT INTO `{$prefix}settings` (`key`, `value`, `type`, `description`)
                            VALUES (?, ?, ?, ?)
                        ");
                        $stmt->execute($setting);
                    }
                    
                    $success[] = "Paramètres par défaut insérés";
                    
                    // Installation terminée
                    $_SESSION['install_complete'] = true;
                }
                
            } catch (Exception $e) {
                $errors[] = "Erreur lors de la création de la configuration: " . $e->getMessage();
            }
            break;
    }
}

// Déterminer l'étape actuelle
$currentStep = $_POST['step'] ?? 'requirements';
if (isset($_SESSION['install_complete'])) {
    $currentStep = 'complete';
}
?>

<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Installation - Système d'Authentification</title>
    
    <!-- Bootstrap 5 CSS -->
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    
    <!-- Font Awesome -->
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    
    <style>
        body {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
        }
        
        .installation-card {
            background: white;
            border-radius: 15px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            overflow: hidden;
        }
        
        .step-indicator {
            display: flex;
            justify-content: space-between;
            padding: 20px;
            background: #f8f9fa;
            border-bottom: 1px solid #dee2e6;
        }
        
        .step {
            display: flex;
            flex-direction: column;
            align-items: center;
            flex: 1;
        }
        
        .step-icon {
            width: 40px;
            height: 40px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            margin-bottom: 5px;
            font-weight: bold;
        }
        
        .step.active .step-icon {
            background: #0d6efd;
            color: white;
        }
        
        .step.completed .step-icon {
            background: #198754;
            color: white;
        }
        
        .step.pending .step-icon {
            background: #dee2e6;
            color: #6c757d;
        }
        
        .step-label {
            font-size: 12px;
            color: #6c757d;
            text-align: center;
        }
        
        .step.active .step-label {
            color: #0d6efd;
            font-weight: bold;
        }
        
        .alert {
            border-radius: 10px;
            border: none;
        }
        
        .requirement-item {
            padding: 10px 15px;
            border-bottom: 1px solid #dee2e6;
        }
        
        .requirement-item:last-child {
            border-bottom: none;
        }
        
        .requirement-status {
            width: 24px;
            height: 24px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 12px;
        }
        
        .status-success {
            background: #d1e7dd;
            color: #0f5132;
        }
        
        .status-warning {
            background: #fff3cd;
            color: #664d03;
        }
        
        .status-error {
            background: #f8d7da;
            color: #842029;
        }
        
        .form-control:focus {
            border-color: #667eea;
            box-shadow: 0 0 0 0.25rem rgba(102, 126, 234, 0.25);
        }
        
        .btn-primary {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            border: none;
            padding: 12px 30px;
            font-weight: 500;
        }
        
        .btn-primary:hover {
            background: linear-gradient(135deg, #5a6fd8 0%, #6a4190 100%);
            transform: translateY(-2px);
            box-shadow: 0 5px 15px rgba(0,0,0,0.2);
        }
    </style>
</head>
<body>
    <div class="container py-5">
        <div class="row justify-content-center">
            <div class="col-md-10 col-lg-8">
                <div class="installation-card">
                    <!-- En-tête -->
                    <div class="text-center p-4 border-bottom">
                        <h1 class="h3 mb-2">
                            <i class="fas fa-shield-alt text-primary me-2"></i>
                            Installation du Système d'Authentification
                        </h1>
                        <p class="text-muted mb-0">
                            Suivez les étapes pour configurer votre système
                        </p>
                    </div>
                    
                    <!-- Indicateur d'étapes -->
                    <div class="step-indicator">
                        <?php
                        $steps = [
                            'requirements' => ['Vérification', 'fas fa-check-circle'],
                            'database' => ['Base de données', 'fas fa-database'],
                            'tables' => ['Tables', 'fas fa-table'],
                            'admin' => ['Administrateur', 'fas fa-user-shield'],
                            'config' => ['Configuration', 'fas fa-cog'],
                            'complete' => ['Terminé', 'fas fa-flag-checkered']
                        ];
                        
                        $stepIndex = 0;
                        foreach ($steps as $stepKey => $stepInfo):
                            $stepClass = '';
                            if ($stepKey === $currentStep) {
                                $stepClass = 'active';
                            } elseif (($stepIndex < array_search($currentStep, array_keys($steps)) && $currentStep !== 'requirements') || 
                                     ($currentStep === 'complete' && $stepKey !== 'complete')) {
                                $stepClass = 'completed';
                            } else {
                                $stepClass = 'pending';
                            }
                            $stepIndex++;
                        ?>
                        <div class="step <?php echo $stepClass; ?>">
                            <div class="step-icon">
                                <?php if ($stepClass === 'completed'): ?>
                                    <i class="fas fa-check"></i>
                                <?php else: ?>
                                    <i class="<?php echo $stepInfo[1]; ?>"></i>
                                <?php endif; ?>
                            </div>
                            <span class="step-label"><?php echo $stepInfo[0]; ?></span>
                        </div>
                        <?php endforeach; ?>
                    </div>
                    
                    <!-- Contenu -->
                    <div class="p-4">
                        <!-- Messages d'erreur -->
                        <?php if (!empty($errors)): ?>
                        <div class="alert alert-danger">
                            <h5 class="alert-heading">
                                <i class="fas fa-exclamation-triangle me-2"></i>
                                Erreurs détectées
                            </h5>
                            <ul class="mb-0">
                                <?php foreach ($errors as $error): ?>
                                <li><?php echo htmlspecialchars($error); ?></li>
                                <?php endforeach; ?>
                            </ul>
                        </div>
                        <?php endif; ?>
                        
                        <!-- Messages d'avertissement -->
                        <?php if (!empty($warnings)): ?>
                        <div class="alert alert-warning">
                            <h5 class="alert-heading">
                                <i class="fas fa-exclamation-circle me-2"></i>
                                Avertissements
                            </h5>
                            <ul class="mb-0">
                                <?php foreach ($warnings as $warning): ?>
                                <li><?php echo htmlspecialchars($warning); ?></li>
                                <?php endforeach; ?>
                            </ul>
                        </div>
                        <?php endif; ?>
                        
                        <!-- Messages de succès -->
                        <?php if (!empty($success)): ?>
                        <div class="alert alert-success">
                            <h5 class="alert-heading">
                                <i class="fas fa-check-circle me-2"></i>
                                Succès
                            </h5>
                            <ul class="mb-0">
                                <?php foreach ($success as $msg): ?>
                                <li><?php echo htmlspecialchars($msg); ?></li>
                                <?php endforeach; ?>
                            </ul>
                        </div>
                        <?php endif; ?>
                        
                        <!-- Formulaire d'installation -->
                        <form method="POST" action="">
                            <?php if ($currentStep === 'requirements'): ?>
                                <!-- Étape 1: Vérification des prérequis -->
                                <div class="mb-4">
                                    <h5 class="mb-3">
                                        <i class="fas fa-list-check me-2"></i>
                                        Vérification des prérequis
                                    </h5>
                                    
                                    <div class="card">
                                        <div class="card-body">
                                            <!-- PHP Version -->
                                            <div class="requirement-item d-flex justify-content-between align-items-center">
                                                <div>
                                                    <strong>PHP 7.4+</strong>
                                                    <div class="text-muted small">Version actuelle: <?php echo PHP_VERSION; ?></div>
                                                </div>
                                                <div class="requirement-status <?php echo version_compare(PHP_VERSION, '7.4.0', '>=') ? 'status-success' : 'status-error'; ?>">
                                                    <?php echo version_compare(PHP_VERSION, '7.4.0', '>=') ? '✓' : '✗'; ?>
                                                </div>
                                            </div>
                                            
                                            <!-- Extensions PHP -->
                                            <?php foreach ($requiredExtensions as $ext => $name): ?>
                                            <div class="requirement-item d-flex justify-content-between align-items-center">
                                                <div>
                                                    <strong>Extension <?php echo $name; ?></strong>
                                                    <div class="text-muted small"><?php echo $ext; ?></div>
                                                </div>
                                                <div class="requirement-status <?php echo extension_loaded($ext) ? 'status-success' : (in_array($ext, ['curl', 'gd']) ? 'status-warning' : 'status-error'); ?>">
                                                    <?php echo extension_loaded($ext) ? '✓' : (in_array($ext, ['curl', 'gd']) ? '!' : '✗'); ?>
                                                </div>
                                            </div>
                                            <?php endforeach; ?>
                                            
                                            <!-- Permissions -->
                                            <?php foreach ($writableDirs as $dir => $desc): ?>
                                            <div class="requirement-item d-flex justify-content-between align-items-center">
                                                <div>
                                                    <strong><?php echo $desc; ?></strong>
                                                    <div class="text-muted small"><?php echo $dir; ?></div>
                                                </div>
                                                <div class="requirement-status <?php echo is_writable($dir) ? 'status-success' : 'status-error'; ?>">
                                                    <?php echo is_writable($dir) ? '✓' : '✗'; ?>
                                                </div>
                                            </div>
                                            <?php endforeach; ?>
                                        </div>
                                    </div>
                                    
                                    <div class="mt-4">
                                        <div class="alert alert-info">
                                            <i class="fas fa-info-circle me-2"></i>
                                            <strong>Important:</strong> Toutes les vérifications doivent être passées (✓) pour continuer. 
                                            Les avertissements (!) sont acceptables mais certaines fonctionnalités pourraient ne pas être disponibles.
                                        </div>
                                    </div>
                                </div>
                                
                                <?php if (empty($errors)): ?>
                                <div class="d-flex justify-content-end">
                                    <button type="submit" name="step" value="database" class="btn btn-primary">
                                        Continuer <i class="fas fa-arrow-right ms-2"></i>
                                    </button>
                                </div>
                                <?php else: ?>
                                <div class="alert alert-danger">
                                    <i class="fas fa-ban me-2"></i>
                                    Impossible de continuer tant que toutes les exigences ne sont pas satisfaites.
                                </div>
                                <?php endif; ?>
                                
                            <?php elseif ($currentStep === 'database'): ?>
                                <!-- Étape 2: Configuration de la base de données -->
                                <div class="mb-4">
                                    <h5 class="mb-3">
                                        <i class="fas fa-database me-2"></i>
                                        Configuration de la base de données
                                    </h5>
                                    
                                    <div class="row">
                                        <div class="col-md-6 mb-3">
                                            <label for="db_host" class="form-label">Hôte MySQL *</label>
                                            <input type="text" 
                                                   class="form-control" 
                                                   id="db_host" 
                                                   name="db_host"
                                                   value="localhost"
                                                   required>
                                            <small class="form-text text-muted">Généralement "localhost"</small>
                                        </div>
                                        
                                        <div class="col-md-6 mb-3">
                                            <label for="db_name" class="form-label">Nom de la base *</label>
                                            <input type="text" 
                                                   class="form-control" 
                                                   id="db_name" 
                                                   name="db_name"
                                                   value="auth_system"
                                                   required>
                                            <small class="form-text text-muted">La base sera créée si elle n'existe pas</small>
                                        </div>
                                    </div>
                                    
                                    <div class="row">
                                        <div class="col-md-6 mb-3">
                                            <label for="db_user" class="form-label">Utilisateur MySQL *</label>
                                            <input type="text" 
                                                   class="form-control" 
                                                   id="db_user" 
                                                   name="db_user"
                                                   value="root"
                                                   required>
                                        </div>
                                        
                                        <div class="col-md-6 mb-3">
                                            <label for="db_pass" class="form-label">Mot de passe MySQL</label>
                                            <input type="password" 
                                                   class="form-control" 
                                                   id="db_pass" 
                                                   name="db_pass">
                                        </div>
                                    </div>
                                    
                                    <div class="mb-3">
                                        <label for="db_prefix" class="form-label">Préfixe des tables (optionnel)</label>
                                        <input type="text" 
                                               class="form-control" 
                                               id="db_prefix" 
                                               name="db_prefix"
                                               placeholder="auth_">
                                        <small class="form-text text-muted">Utile pour les installations multiples</small>
                                    </div>
                                    
                                    <div class="alert alert-info">
                                        <i class="fas fa-info-circle me-2"></i>
                                        <strong>Note:</strong> Assurez-vous que l'utilisateur MySQL a les droits de création de base de données et de tables.
                                    </div>
                                </div>
                                
                                <div class="d-flex justify-content-between">
                                    <button type="submit" name="step" value="requirements" class="btn btn-outline-secondary">
                                        <i class="fas fa-arrow-left me-2"></i>Retour
                                    </button>
                                    <button type="submit" name="step" value="tables" class="btn btn-primary">
                                        Continuer <i class="fas fa-arrow-right ms-2"></i>
                                    </button>
                                </div>
                                
                            <?php elseif ($currentStep === 'tables'): ?>
                                <!-- Étape 3: Création des tables -->
                                <div class="mb-4">
                                    <h5 class="mb-3">
                                        <i class="fas fa-table me-2"></i>
                                        Création des tables de la base de données
                                    </h5>
                                    
                                    <div class="card">
                                        <div class="card-body">
                                            <p>Les tables suivantes seront créées :</p>
                                            
                                            <ul class="list-group list-group-flush">
                                                <li class="list-group-item d-flex align-items-center">
                                                    <i class="fas fa-users text-primary me-3"></i>
                                                    <div>
                                                        <strong>users</strong>
                                                        <div class="text-muted small">Stocke les informations des utilisateurs</div>
                                                    </div>
                                                </li>
                                                <li class="list-group-item d-flex align-items-center">
                                                    <i class="fas fa-desktop text-info me-3"></i>
                                                    <div>
                                                        <strong>user_sessions</strong>
                                                        <div class="text-muted small">Gère les sessions utilisateur</div>
                                                    </div>
                                                </li>
                                                <li class="list-group-item d-flex align-items-center">
                                                    <i class="fas fa-key text-warning me-3"></i>
                                                    <div>
                                                        <strong>remember_tokens</strong>
                                                        <div class="text-muted small">Tokens "Se souvenir de moi"</div>
                                                    </div>
                                                </li>
                                                <li class="list-group-item d-flex align-items-center">
                                                    <i class="fas fa-history text-danger me-3"></i>
                                                    <div>
                                                        <strong>login_attempts</strong>
                                                        <div class="text-muted small">Historique des connexions</div>
                                                    </div>
                                                </li>
                                                <li class="list-group-item d-flex align-items-center">
                                                    <i class="fas fa-chart-line text-success me-3"></i>
                                                    <div>
                                                        <strong>activity_logs</strong>
                                                        <div class="text-muted small">Logs d'activité</div>
                                                    </div>
                                                </li>
                                                <li class="list-group-item d-flex align-items-center">
                                                    <i class="fas fa-cog text-secondary me-3"></i>
                                                    <div>
                                                        <strong>settings</strong>
                                                        <div class="text-muted small">Paramètres de l'application</div>
                                                    </div>
                                                </li>
                                            </ul>
                                            
                                            <div class="mt-3 alert alert-warning">
                                                <i class="fas fa-exclamation-triangle me-2"></i>
                                                <strong>Attention:</strong> Si les tables existent déjà, elles ne seront pas écrasées.
                                            </div>
                                        </div>
                                    </div>
                                </div>
                                
                                <div class="d-flex justify-content-between">
                                    <button type="submit" name="step" value="database" class="btn btn-outline-secondary">
                                        <i class="fas fa-arrow-left me-2"></i>Retour
                                    </button>
                                    <button type="submit" name="step" value="admin" class="btn btn-primary">
                                        Créer les tables <i class="fas fa-database ms-2"></i>
                                    </button>
                                </div>
                                
                            <?php elseif ($currentStep === 'admin'): ?>
                                <!-- Étape 4: Compte administrateur -->
                                <div class="mb-4">
                                    <h5 class="mb-3">
                                        <i class="fas fa-user-shield me-2"></i>
                                        Compte administrateur
                                    </h5>
                                    
                                    <div class="alert alert-info mb-4">
                                        <i class="fas fa-info-circle me-2"></i>
                                        Créez le compte administrateur principal. Ce compte aura tous les droits sur le système.
                                    </div>
                                    
                                    <div class="row">
                                        <div class="col-md-6 mb-3">
                                            <label for="admin_username" class="form-label">Nom d'utilisateur *</label>
                                            <input type="text" 
                                                   class="form-control" 
                                                   id="admin_username" 
                                                   name="admin_username"
                                                   value="admin"
                                                   required>
                                            <small class="form-text text-muted">Utilisé pour se connecter</small>
                                        </div>
                                        
                                        <div class="col-md-6 mb-3">
                                            <label for="admin_email" class="form-label">Adresse email *</label>
                                            <input type="email" 
                                                   class="form-control" 
                                                   id="admin_email" 
                                                   name="admin_email"
                                                   required>
                                            <small class="form-text text-muted">Doit être valide pour les notifications</small>
                                        </div>
                                    </div>
                                    
                                    <div class="row">
                                        <div class="col-md-6 mb-3">
                                            <label for="admin_password" class="form-label">Mot de passe *</label>
                                            <input type="password" 
                                                   class="form-control" 
                                                   id="admin_password" 
                                                   name="admin_password"
                                                   required
                                                   minlength="8">
                                            <small class="form-text text-muted">Minimum 8 caractères</small>
                                        </div>
                                        
                                        <div class="col-md-6 mb-3">
                                            <label for="admin_password_confirm" class="form-label">Confirmer le mot de passe *</label>
                                            <input type="password" 
                                                   class="form-control" 
                                                   id="admin_password_confirm" 
                                                   name="admin_password_confirm"
                                                   required
                                                   minlength="8">
                                        </div>
                                    </div>
                                    
                                    <div class="alert alert-warning">
                                        <i class="fas fa-exclamation-triangle me-2"></i>
                                        <strong>Important:</strong> Notez ces informations. Vous en aurez besoin pour vous connecter.
                                    </div>
                                </div>
                                
                                <script>
                                // Vérification de la correspondance des mots de passe
                                document.getElementById('admin_password_confirm').addEventListener('input', function() {
                                    const password = document.getElementById('admin_password').value;
                                    const confirm = this.value;
                                    
                                    if (confirm.length > 0 && password !== confirm) {
                                        this.setCustomValidity('Les mots de passe ne correspondent pas');
                                    } else {
                                        this.setCustomValidity('');
                                    }
                                });
                                </script>
                                
                                <div class="d-flex justify-content-between">
                                    <button type="submit" name="step" value="tables" class="btn btn-outline-secondary">
                                        <i class="fas fa-arrow-left me-2"></i>Retour
                                    </button>
                                    <button type="submit" name="step" value="config" class="btn btn-primary">
                                        Créer le compte <i class="fas fa-user-plus ms-2"></i>
                                    </button>
                                </div>
                                
                            <?php elseif ($currentStep === 'config'): ?>
                                <!-- Étape 5: Configuration générale -->
                                <div class="mb-4">
                                    <h5 class="mb-3">
                                        <i class="fas fa-cog me-2"></i>
                                        Configuration générale
                                    </h5>
                                    
                                    <div class="row">
                                        <div class="col-md-6 mb-3">
                                            <label for="site_name" class="form-label">Nom du site *</label>
                                            <input type="text" 
                                                   class="form-control" 
                                                   id="site_name" 
                                                   name="site_name"
                                                   value="Système d'Authentification"
                                                   required>
                                        </div>
                                        
                                        <div class="col-md-6 mb-3">
                                            <label for="site_url" class="form-label">URL du site *</label>
                                            <input type="url" 
                                                   class="form-control" 
                                                   id="site_url" 
                                                   name="site_url"
                                                   value="<?php echo 'http://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['PHP_SELF']); ?>"
                                                   required>
                                            <small class="form-text text-muted">Sans le slash final</small>
                                        </div>
                                    </div>
                                    
                                    <div class="mb-3">
                                        <div class="form-check">
                                            <input type="checkbox" 
                                                   class="form-check-input" 
                                                   id="enable_oauth" 
                                                   name="enable_oauth"
                                                   checked>
                                            <label class="form-check-label" for="enable_oauth">
                                                Activer l'authentification OAuth (Google, Facebook, Microsoft)
                                            </label>
                                        </div>
                                        <small class="form-text text-muted">
                                            Vous pourrez configurer les clés API plus tard dans le fichier .env
                                        </small>
                                    </div>
                                    
                                    <div class="mb-3">
                                        <div class="form-check">
                                            <input type="checkbox" 
                                                   class="form-check-input" 
                                                   id="enable_email" 
                                                   name="enable_email"
                                                   checked>
                                            <label class="form-check-label" for="enable_email">
                                                Activer l'envoi d'emails (notifications, réinitialisation)
                                            </label>
                                        </div>
                                        <small class="form-text text-muted">
                                            Configurez les paramètres SMTP dans le fichier .env
                                        </small>
                                    </div>
                                    
                                    <div class="alert alert-success">
                                        <i class="fas fa-check-circle me-2"></i>
                                        <strong>Dernière étape !</strong> Le fichier de configuration sera généré avec les paramètres ci-dessus.
                                    </div>
                                </div>
                                
                                <div class="d-flex justify-content-between">
                                    <button type="submit" name="step" value="admin" class="btn btn-outline-secondary">
                                        <i class="fas fa-arrow-left me-2"></i>Retour
                                    </button>
                                    <button type="submit" name="step" value="complete" class="btn btn-primary">
                                        Finaliser l'installation <i class="fas fa-flag-checkered ms-2"></i>
                                    </button>
                                </div>
                                
                            <?php elseif ($currentStep === 'complete'): ?>
                                <!-- Étape 6: Installation terminée -->
                                <div class="text-center py-5">
                                    <div class="mb-4">
                                        <i class="fas fa-check-circle text-success" style="font-size: 5rem;"></i>
                                    </div>
                                    
                                    <h3 class="mb-3">Installation terminée avec succès !</h3>
                                    
                                    <p class="text-muted mb-4">
                                        Le système d'authentification a été installé avec succès sur votre serveur.
                                    </p>
                                    
                                    <div class="card mb-4">
                                        <div class="card-body text-start">
                                            <h6 class="card-title mb-3">
                                                <i class="fas fa-clipboard-list me-2"></i>Informations d'accès
                                            </h6>
                                            
                                            <div class="mb-3">
                                                <strong>URL de connexion :</strong><br>
                                                <code><?php echo $_SESSION['install_config']['site_url'] ?? ''; ?>/login.php</code>
                                            </div>
                                            
                                            <div class="mb-3">
                                                <strong>Compte administrateur :</strong><br>
                                                <table class="table table-sm">
                                                    <tr>
                                                        <td>Nom d'utilisateur :</td>
                                                        <td><code><?php echo $_SESSION['install_admin']['username'] ?? ''; ?></code></td>
                                                    </tr>
                                                    <tr>
                                                        <td>Email :</td>
                                                        <td><code><?php echo $_SESSION['install_admin']['email'] ?? ''; ?></code></td>
                                                    </tr>
                                                    <tr>
                                                        <td>Mot de passe :</td>
                                                        <td><code>********</code> (celui que vous avez défini)</td>
                                                    </tr>
                                                </table>
                                            </div>
                                            
                                            <div class="alert alert-warning">
                                                <i class="fas fa-exclamation-triangle me-2"></i>
                                                <strong>Sécurité :</strong> Changez le mot de passe administrateur après votre première connexion.
                                            </div>
                                        </div>
                                    </div>
                                    
                                    <div class="mb-4">
                                        <h6 class="mb-3">Étapes suivantes recommandées :</h6>
                                        <div class="d-flex flex-wrap justify-content-center gap-2">
                                            <a href="login.php" class="btn btn-primary">
                                                <i class="fas fa-sign-in-alt me-2"></i>Se connecter
                                            </a>
                                            <a href="dashboard.php" class="btn btn-outline-primary">
                                                <i class="fas fa-tachometer-alt me-2"></i>Tableau de bord
                                            </a>
                                            <a href=".env" class="btn btn-outline-info" target="_blank">
                                                <i class="fas fa-file-code me-2"></i>Voir la configuration
                                            </a>
                                            <a href="profile.php" class="btn btn-outline-success">
                                                <i class="fas fa-user-cog me-2"></i>Configurer le profil
                                            </a>
                                        </div>
                                    </div>
                                    
                                    <div class="alert alert-danger">
                                        <i class="fas fa-trash-alt me-2"></i>
                                        <strong>Sécurité importante :</strong> Supprimez le fichier <code>installation.php</code> pour éviter toute réinstallation non autorisée.
                                        <div class="mt-2">
                                            <button type="button" class="btn btn-sm btn-danger" onclick="deleteInstallationFile()">
                                                <i class="fas fa-trash me-1"></i>Supprimer maintenant
                                            </button>
                                        </div>
                                    </div>
                                    
                                    <script>
                                    function deleteInstallationFile() {
                                        if (confirm('Êtes-vous sûr de vouloir supprimer le fichier d\'installation ? Cette action est irréversible.')) {
                                            fetch('delete-installation.php')
                                                .then(response => response.json())
                                                .then(data => {
                                                    if (data.success) {
                                                        alert('Fichier d\'installation supprimé avec succès.');
                                                        location.reload();
                                                    } else {
                                                        alert('Erreur : ' + data.message);
                                                    }
                                                })
                                                .catch(error => {
                                                    alert('Erreur lors de la suppression : ' + error);
                                                });
                                        }
                                    }
                                    </script>
                                </div>
                                
                                <div class="d-flex justify-content-center">
                                    <a href="index.php" class="btn btn-lg btn-success">
                                        <i class="fas fa-rocket me-2"></i>Commencer à utiliser le système
                                    </a>
                                </div>
                            <?php endif; ?>
                        </form>
                    </div>
                    
                    <!-- Pied de page -->
                    <div class="p-3 border-top text-center text-muted">
                        <small>
                            Système d'Authentification PHP &copy; <?php echo date('Y'); ?> 
                            - Version 1.0.0
                        </small>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Bootstrap 5 JS Bundle with Popper -->
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
    
    <script>
    // Validation en temps réel
    document.addEventListener('DOMContentLoaded', function() {
        // Validation de l'URL
        const urlInput = document.getElementById('site_url');
        if (urlInput) {
            urlInput.addEventListener('change', function() {
                let url = this.value;
                // Supprimer le slash final s'il existe
                if (url.endsWith('/')) {
                    url = url.slice(0, -1);
                    this.value = url;
                }
                
                // Vérifier le format
                const pattern = /^https?:\/\/.+\..+/;
                if (!pattern.test(url)) {
                    this.setCustomValidity('URL invalide. Format attendu: http://example.com');
                } else {
                    this.setCustomValidity('');
                }
            });
        }
        
        // Validation du mot de passe administrateur
        const adminPassword = document.getElementById('admin_password');
        if (adminPassword) {
            adminPassword.addEventListener('input', function() {
                if (this.value.length < 8) {
                    this.setCustomValidity('Le mot de passe doit contenir au moins 8 caractères');
                } else {
                    this.setCustomValidity('');
                }
            });
        }
    });
    </script>
</body>
</html>

<?php
// Nettoyer la session après installation complète
if ($currentStep === 'complete') {
    session_destroy();
}
?>
