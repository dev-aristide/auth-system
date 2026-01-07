<?php
// config.php
session_start();

// Charger les variables d'environnement
if (file_exists(__DIR__ . '/../.env')) {
    $lines = file(__DIR__ . '/../.env', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    foreach ($lines as $line) {
        if (strpos(trim($line), '#') === 0) continue;
        if (strpos($line, '=') !== false) {
            list($key, $value) = explode('=', $line, 2);
            $key = trim($key);
            $value = trim($value);
            
            // Supprimer les guillemets éventuels
            if (preg_match('/^"(.*)"$/', $value, $matches)) {
                $value = $matches[1];
            } elseif (preg_match('/^\'(.*)\'$/', $value, $matches)) {
                $value = $matches[1];
            }
            
            $_ENV[$key] = $value;
        }
    }
}

// Constantes de l'application
define('SITE_URL', $_ENV['SITE_URL'] ?? 'http://localhost');
define('SITE_NAME', $_ENV['SITE_NAME'] ?? 'Mon Application');
define('SECRET_KEY', $_ENV['SECRET_KEY'] ?? 'default_secret_key_change_me');
define('DEBUG_MODE', isset($_ENV['DEBUG_MODE']) && $_ENV['DEBUG_MODE'] === 'true');

// Configuration OAuth
$oauthConfig = [
    'google' => [
        'client_id' => $_ENV['GOOGLE_CLIENT_ID'] ?? '',
        'client_secret' => $_ENV['GOOGLE_CLIENT_SECRET'] ?? '',
        'redirect_uri' => $_ENV['GOOGLE_REDIRECT_URI'] ?? SITE_URL . '/oauth-google.php',
        'scope' => ['email', 'profile']
    ],
    'facebook' => [
        'client_id' => $_ENV['FACEBOOK_CLIENT_ID'] ?? '',
        'client_secret' => $_ENV['FACEBOOK_CLIENT_SECRET'] ?? '',
        'redirect_uri' => $_ENV['FACEBOOK_REDIRECT_URI'] ?? SITE_URL . '/oauth-facebook.php',
        'graph_api_version' => 'v18.0',
        'scope' => ['email', 'public_profile']
    ],
    'microsoft' => [
        'client_id' => $_ENV['MICROSOFT_CLIENT_ID'] ?? '',
        'client_secret' => $_ENV['MICROSOFT_CLIENT_SECRET'] ?? '',
        'tenant_id' => $_ENV['MICROSOFT_TENANT_ID'] ?? 'common',
        'redirect_uri' => $_ENV['MICROSOFT_REDIRECT_URI'] ?? SITE_URL . '/oauth-microsoft.php',
        'scope' => ['openid', 'profile', 'email', 'User.Read']
    ]
];

// Configuration base de données
$dbConfig = [
    'host' => $_ENV['DB_HOST'] ?? 'localhost',
    'name' => $_ENV['DB_NAME'] ?? 'auth_system',
    'user' => $_ENV['DB_USER'] ?? 'root',
    'pass' => $_ENV['DB_PASS'] ?? '',
    'charset' => 'utf8mb4',
    'options' => [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4",
        PDO::ATTR_PERSISTENT => false
    ]
];

// Configuration de l'application
$appConfig = [
    'session' => [
        'lifetime' => 86400, // 24 heures
        'path' => '/',
        'domain' => '',
        'secure' => isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on',
        'httponly' => true,
        'samesite' => 'Strict'
    ],
    'csrf' => [
        'token_name' => 'csrf_token',
        'session_name' => 'csrf_tokens'
    ],
    'password' => [
        'algorithm' => PASSWORD_BCRYPT,
        'cost' => 12,
        'min_length' => 8
    ],
    'uploads' => [
        'max_size' => 5 * 1024 * 1024, // 5MB
        'allowed_types' => ['jpg', 'jpeg', 'png', 'gif'],
        'path' => __DIR__ . '/../uploads/avatars/'
    ]
];

// Configuration des sessions
session_set_cookie_params(
    $appConfig['session']['lifetime'],
    $appConfig['session']['path'],
    $appConfig['session']['domain'],
    $appConfig['session']['secure'],
    $appConfig['session']['httponly']
);

// Gestion des erreurs
if (DEBUG_MODE) {
    error_reporting(E_ALL);
    ini_set('display_errors', 1);
    ini_set('display_startup_errors', 1);
} else {
    error_reporting(E_ALL & ~E_DEPRECATED & ~E_STRICT);
    ini_set('display_errors', 0);
    ini_set('log_errors', 1);
    
    // Créer le dossier logs si nécessaire
    $logDir = __DIR__ . '/../logs';
    if (!file_exists($logDir)) {
        mkdir($logDir, 0755, true);
    }
    ini_set('error_log', $logDir . '/error.log');
}

// Timezone
date_default_timezone_set($_ENV['TIMEZONE'] ?? 'Europe/Paris');

// Headers de sécurité
header('X-Frame-Options: DENY');
header('X-XSS-Protection: 1; mode=block');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('Permissions-Policy: geolocation=(), microphone=(), camera=()');

// Vérifier si HTTPS est requis
if (($_ENV['FORCE_HTTPS'] ?? 'false') === 'true' && !isset($_SERVER['HTTPS'])) {
    $redirect = 'https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'];
    header('Location: ' . $redirect);
    exit();
}

// Vérifier et créer les dossiers nécessaires
$requiredDirs = [
    __DIR__ . '/../uploads/avatars',
    __DIR__ . '/../logs',
    __DIR__ . '/../cache'
];

foreach ($requiredDirs as $dir) {
    if (!file_exists($dir)) {
        mkdir($dir, 0755, true);
    }
}

// Fonction pour charger les classes automatiquement
spl_autoload_register(function ($className) {
    $paths = [
        __DIR__ . '/',
        __DIR__ . '/../vendor/',
        __DIR__ . '/../classes/'
    ];
    
    foreach ($paths as $path) {
        $file = $path . $className . '.php';
        if (file_exists($file)) {
            require_once $file;
            return;
        }
    }
});

// Inclure Composer s'il existe
$composerAutoload = __DIR__ . '/../vendor/autoload.php';
if (file_exists($composerAutoload)) {
    require_once $composerAutoload;
}

// Initialiser les messages flash
if (!isset($_SESSION['flash_messages'])) {
    $_SESSION['flash_messages'] = [];
}

// Initialiser le token CSRF
if (!isset($_SESSION[$appConfig['csrf']['session_name']])) {
    $_SESSION[$appConfig['csrf']['session_name']] = [];
}
?>
