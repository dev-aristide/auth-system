<?php
// functions.php
require_once 'config.php';
require_once 'database.php';

/**
 * Fonctions de sécurité
 */
function sanitize($input, $type = 'string') {
    if (is_array($input)) {
        return array_map(fn($item) => sanitize($item, $type), $input);
    }
    
    $input = trim($input);
    
    switch ($type) {
        case 'email':
            $input = filter_var($input, FILTER_SANITIZE_EMAIL);
            break;
            
        case 'url':
            $input = filter_var($input, FILTER_SANITIZE_URL);
            break;
            
        case 'int':
            $input = filter_var($input, FILTER_SANITIZE_NUMBER_INT);
            break;
            
        case 'float':
            $input = filter_var($input, FILTER_SANITIZE_NUMBER_FLOAT, FILTER_FLAG_ALLOW_FRACTION);
            break;
            
        case 'string':
        default:
            $input = filter_var($input, FILTER_SANITIZE_STRING, FILTER_FLAG_NO_ENCODE_QUOTES);
            $input = htmlspecialchars($input, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            break;
    }
    
    return $input;
}

function validateEmail($email) {
    return filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
}

function validateURL($url) {
    return filter_var($url, FILTER_VALIDATE_URL) !== false;
}

function generateToken($length = 32) {
    return bin2hex(random_bytes($length));
}

function generateSecureToken() {
    return sprintf(
        '%04x%04x-%04x-%04x-%04x-%04x%04x%04x',
        mt_rand(0, 0xffff), mt_rand(0, 0xffff),
        mt_rand(0, 0xffff),
        mt_rand(0, 0x0fff) | 0x4000,
        mt_rand(0, 0x3fff) | 0x8000,
        mt_rand(0, 0xffff), mt_rand(0, 0xffff), mt_rand(0, 0xffff)
    );
}

function hashPassword($password) {
    global $appConfig;
    return password_hash($password, $appConfig['password']['algorithm'], [
        'cost' => $appConfig['password']['cost']
    ]);
}

function verifyPassword($password, $hash) {
    return password_verify($password, $hash);
}

function passwordStrength($password) {
    $score = 0;
    
    // Longueur minimale
    if (strlen($password) >= 8) $score++;
    if (strlen($password) >= 12) $score++;
    
    // Contient des minuscules
    if (preg_match('/[a-z]/', $password)) $score++;
    
    // Contient des majuscules
    if (preg_match('/[A-Z]/', $password)) $score++;
    
    // Contient des chiffres
    if (preg_match('/[0-9]/', $password)) $score++;
    
    // Contient des caractères spéciaux
    if (preg_match('/[^a-zA-Z0-9]/', $password)) $score++;
    
    return [
        'score' => $score,
        'strength' => $score >= 5 ? 'strong' : ($score >= 3 ? 'medium' : 'weak'),
        'message' => $score >= 5 ? 'Mot de passe fort' : 
                    ($score >= 3 ? 'Mot de passe moyen' : 'Mot de passe faible')
    ];
}

/**
 * Fonctions de session et authentification
 */
function isLoggedIn() {
    return isset($_SESSION['user_id']) && isset($_SESSION['user_token']);
}

function requireLogin($redirect = 'login.php') {
    if (!isLoggedIn()) {
        addFlash('error', 'Veuillez vous connecter pour accéder à cette page.');
        redirect($redirect);
    }
}

function requireGuest($redirect = 'dashboard.php') {
    if (isLoggedIn()) {
        redirect($redirect);
    }
}

function getUser() {
    if (!isLoggedIn()) {
        return null;
    }
    
    $user_id = $_SESSION['user_id'];
    $user_token = $_SESSION['user_token'];
    
    // Vérifier la session
    $sql = "SELECT u.*, s.session_token 
            FROM users u 
            JOIN user_sessions s ON u.id = s.user_id 
            WHERE u.id = ? AND s.session_token = ? AND s.expires_at > NOW() 
            AND u.is_active = TRUE";
    
    $user = db()->fetch($sql, [$user_id, $user_token]);
    
    if (!$user) {
        logout();
        return null;
    }
    
    return $user;
}

function getUserById($id) {
    $sql = "SELECT * FROM users WHERE id = ? AND is_active = TRUE";
    return db()->fetch($sql, [$id]);
}

function createUserSession($user_id, $ip = null, $user_agent = null) {
    $token = generateToken(64);
    $expires = dateAdd(30, 'DAY');
    
    $ip = $ip ?? $_SERVER['REMOTE_ADDR'];
    $user_agent = $user_agent ?? $_SERVER['HTTP_USER_AGENT'];
    
    $sql = "INSERT INTO user_sessions (user_id, session_token, ip_address, user_agent, expires_at) 
            VALUES (?, ?, ?, ?, ?)";
    
    db()->execute($sql, [$user_id, $token, $ip, $user_agent, $expires]);
    
    return $token;
}

function updateUserSession($user_id, $old_token) {
    // Invalider l'ancienne session
    db()->execute(
        "DELETE FROM user_sessions WHERE user_id = ? AND session_token = ?",
        [$user_id, $old_token]
    );
    
    // Créer une nouvelle session
    return createUserSession($user_id);
}

function logout($everywhere = false) {
    $user = getUser();
    
    if ($user) {
        if ($everywhere) {
            // Supprimer toutes les sessions
            db()->execute(
                "DELETE FROM user_sessions WHERE user_id = ?",
                [$user['id']]
            );
        } else {
            // Supprimer seulement la session actuelle
            db()->execute(
                "DELETE FROM user_sessions WHERE user_id = ? AND session_token = ?",
                [$user['id'], $user['session_token']]
            );
        }
    }
    
    // Détruire la session PHP
    $_SESSION = [];
    
    if (ini_get("session.use_cookies")) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000,
            $params["path"], $params["domain"],
            $params["secure"], $params["httponly"]
        );
    }
    
    session_destroy();
}

/**
 * Fonctions de messages flash
 */
function addFlash($type, $message) {
    if (!isset($_SESSION['flash_messages'])) {
        $_SESSION['flash_messages'] = [];
    }
    
    $_SESSION['flash_messages'][] = [
        'type' => $type,
        'message' => $message,
        'time' => time()
    ];
}

function getFlashes() {
    if (isset($_SESSION['flash_messages'])) {
        $messages = $_SESSION['flash_messages'];
        unset($_SESSION['flash_messages']);
        return $messages;
    }
    
    return [];
}

function displayFlashes() {
    $flashes = getFlashes();
    
    if (empty($flashes)) {
        return '';
    }
    
    $html = '';
    foreach ($flashes as $flash) {
        $class = match($flash['type']) {
            'success' => 'alert-success',
            'error' => 'alert-danger',
            'warning' => 'alert-warning',
            'info' => 'alert-info',
            default => 'alert-primary'
        };
        
        $icon = match($flash['type']) {
            'success' => '✓',
            'error' => '✗',
            'warning' => '⚠',
            'info' => 'ℹ',
            default => ''
        };
        
        $html .= sprintf(
            '<div class="alert %s">%s %s</div>',
            $class,
            $icon,
            htmlspecialchars($flash['message'])
        );
    }
    
    return $html;
}

/**
 * Fonctions CSRF
 */
function generateCsrfToken($name = 'default') {
    global $appConfig;
    
    $token = generateToken(32);
    $_SESSION[$appConfig['csrf']['session_name']][$name] = [
        'token' => $token,
        'expires' => time() + 3600 // 1 heure
    ];
    
    return $token;
}

function getCsrfToken($name = 'default') {
    global $appConfig;
    
    if (isset($_SESSION[$appConfig['csrf']['session_name']][$name])) {
        $tokenData = $_SESSION[$appConfig['csrf']['session_name']][$name];
        
        // Vérifier l'expiration
        if ($tokenData['expires'] > time()) {
            return $tokenData['token'];
        }
    }
    
    return generateCsrfToken($name);
}

function validateCsrfToken($token, $name = 'default') {
    global $appConfig;
    
    if (!isset($_SESSION[$appConfig['csrf']['session_name']][$name])) {
        return false;
    }
    
    $tokenData = $_SESSION[$appConfig['csrf']['session_name']][$name];
    
    // Vérifier l'expiration
    if ($tokenData['expires'] <= time()) {
        unset($_SESSION[$appConfig['csrf']['session_name']][$name]);
        return false;
    }
    
    // Comparer les tokens
    if (!hash_equals($tokenData['token'], $token)) {
        return false;
    }
    
    // Token valide, on le supprime pour usage unique
    unset($_SESSION[$appConfig['csrf']['session_name']][$name]);
    
    return true;
}

function csrfField($name = 'default') {
    $token = getCsrfToken($name);
    return sprintf('<input type="hidden" name="csrf_token" value="%s">', htmlspecialchars($token));
}

/**
 * Fonctions de redirection et URL
 */
function redirect($url, $statusCode = 302) {
    if (!headers_sent()) {
        header("Location: $url", true, $statusCode);
        exit;
    } else {
        echo "<script>window.location.href='$url';</script>";
        echo "<noscript><meta http-equiv='refresh' content='0;url=$url'></noscript>";
        exit;
    }
}

function url($path = '') {
    return SITE_URL . '/' . ltrim($path, '/');
}

function currentUrl() {
    $protocol = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on' ? 'https' : 'http';
    return $protocol . '://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'];
}

function previousUrl() {
    return $_SERVER['HTTP_REFERER'] ?? url();
}

/**
 * Fonctions de validation
 */
function validateRequired($fields, $data) {
    $errors = [];
    
    foreach ($fields as $field) {
        if (!isset($data[$field]) || trim($data[$field]) === '') {
            $errors[$field] = "Le champ $field est requis.";
        }
    }
    
    return $errors;
}

function validateLength($field, $value, $min = null, $max = null) {
    $length = mb_strlen($value, 'UTF-8');
    $errors = [];
    
    if ($min !== null && $length < $min) {
        $errors[] = "Doit contenir au moins $min caractères.";
    }
    
    if ($max !== null && $length > $max) {
        $errors[] = "Ne doit pas dépasser $max caractères.";
    }
    
    return $errors;
}

function validateUsername($username) {
    $errors = [];
    
    if (!preg_match('/^[a-zA-Z0-9_\-\.]+$/', $username)) {
        $errors[] = "Le nom d'utilisateur ne peut contenir que des lettres, chiffres, tirets et underscores.";
    }
    
    if (strlen($username) < 3) {
        $errors[] = "Le nom d'utilisateur doit faire au moins 3 caractères.";
    }
    
    if (strlen($username) > 50) {
        $errors[] = "Le nom d'utilisateur ne doit pas dépasser 50 caractères.";
    }
    
    return $errors;
}

/**
 * Fonctions de formatage
 */
function formatDate($date, $format = 'd/m/Y H:i') {
    if (empty($date)) {
        return '';
    }
    
    $datetime = new DateTime($date);
    return $datetime->format($format);
}

function formatFileSize($bytes) {
    $units = ['B', 'KB', 'MB', 'GB', 'TB'];
    
    for ($i = 0; $bytes >= 1024 && $i < count($units) - 1; $i++) {
        $bytes /= 1024;
    }
    
    return round($bytes, 2) . ' ' . $units[$i];
}

function truncate($string, $length = 100, $suffix = '...') {
    if (mb_strlen($string, 'UTF-8') <= $length) {
        return $string;
    }
    
    return mb_substr($string, 0, $length, 'UTF-8') . $suffix;
}

/**
 * Fonctions de mail
 */
function sendEmail($to, $subject, $body, $headers = []) {
    $defaultHeaders = [
        'From' => $_ENV['MAIL_FROM'] ?? 'noreply@' . parse_url(SITE_URL, PHP_URL_HOST),
        'Reply-To' => $_ENV['MAIL_REPLY_TO'] ?? $_ENV['MAIL_FROM'] ?? 'noreply@' . parse_url(SITE_URL, PHP_URL_HOST),
        'MIME-Version' => '1.0',
        'Content-Type' => 'text/html; charset=UTF-8',
        'X-Mailer' => 'PHP/' . phpversion()
    ];
    
    $headers = array_merge($defaultHeaders, $headers);
    
    $headerString = '';
    foreach ($headers as $key => $value) {
        $headerString .= "$key: $value\r\n";
    }
    
    return mail($to, $subject, $body, $headerString);
}

function sendVerificationEmail($email, $token) {
    $verificationUrl = url("verify-email.php?token=$token");
    $subject = "Vérification de votre adresse email";
    
    $body = "
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset='UTF-8'>
        <title>Vérification d'email</title>
    </head>
    <body style='font-family: Arial, sans-serif;'>
        <div style='max-width: 600px; margin: 0 auto; padding: 20px;'>
            <h2>Bonjour !</h2>
            <p>Merci de vous être inscrit. Pour activer votre compte, veuillez cliquer sur le lien ci-dessous :</p>
            <p style='text-align: center; margin: 30px 0;'>
                <a href='$verificationUrl' style='background-color: #4CAF50; color: white; padding: 15px 30px; text-decoration: none; border-radius: 5px;'>
                    Vérifier mon email
                </a>
            </p>
            <p>Si le bouton ne fonctionne pas, vous pouvez copier-coller ce lien dans votre navigateur :</p>
            <p style='word-break: break-all; color: #666;'>$verificationUrl</p>
            <p>Ce lien expirera dans 24 heures.</p>
            <hr style='border: none; border-top: 1px solid #eee; margin: 30px 0;'>
            <p style='color: #999; font-size: 12px;'>
                Si vous n'avez pas créé de compte, vous pouvez ignorer cet email.
            </p>
        </div>
    </body>
    </html>
    ";
    
    return sendEmail($email, $subject, $body);
}

/**
 * Fonctions de débogage
 */
function debug($data, $die = false) {
    echo '<pre>';
    print_r($data);
    echo '</pre>';
    
    if ($die) {
        die();
    }
}

function logError($message, $context = []) {
    $logMessage = date('[Y-m-d H:i:s]') . " - $message";
    
    if (!empty($context)) {
        $logMessage .= " - Context: " . json_encode($context, JSON_PRETTY_PRINT);
    }
    
    error_log($logMessage);
}

/**
 * Fonctions anti-bruteforce
 */
function recordLoginAttempt($email, $success) {
    $ip = $_SERVER['REMOTE_ADDR'];
    $user_agent = $_SERVER['HTTP_USER_AGENT'];
    
    $sql = "INSERT INTO login_attempts (email, ip_address, user_agent, success, attempted_at) 
            VALUES (?, ?, ?, ?, NOW())";
    
    db()->execute($sql, [$email, $ip, $user_agent, $success ? 1 : 0]);
}

function isBruteforce($email, $maxAttempts = 5, $minutes = 15) {
    $sql = "SELECT COUNT(*) as attempts 
            FROM login_attempts 
            WHERE email = ? AND success = 0 
            AND attempted_at > DATE_SUB(NOW(), INTERVAL ? MINUTE)";
    
    $attempts = db()->fetchColumn($sql, [$email, $minutes]);
    
    return $attempts >= $maxAttempts;
}

function cleanupLoginAttempts($hours = 24) {
    $sql = "DELETE FROM login_attempts WHERE attempted_at < DATE_SUB(NOW(), INTERVAL ? HOUR)";
    db()->execute($sql, [$hours]);
}
?>
