<?php
// admin/monitoring.php
require_once '../includes/config.php';
require_once '../includes/functions.php';

// Vérifier la connexion et le rôle administrateur
requireLogin();
$user = getUser();

if (!$user || $user['role'] !== 'admin') {
    addFlash('error', 'Accès non autorisé. Réservé aux administrateurs.');
    redirect('../login.php');
}

// Fonctions de monitoring
function getSystemStats() {
    $stats = [];
    
    // Statistiques utilisateurs
    $stats['total_users'] = db()->count('users', 'is_active = TRUE');
    $stats['active_today'] = db()->count('users', 'last_activity >= DATE_SUB(NOW(), INTERVAL 1 DAY) AND is_active = TRUE');
    $stats['verified_users'] = db()->count('users', 'email_verified = TRUE AND is_active = TRUE');
    $stats['admin_users'] = db()->count('users', 'role = "admin" AND is_active = TRUE');
    
    // Statistiques sessions
    $stats['active_sessions'] = db()->count('user_sessions', 'expires_at > NOW()');
    $stats['sessions_today'] = db()->count('user_sessions', 'created_at >= CURDATE()');
    
    // Tentatives de connexion
    $stats['failed_logins_today'] = db()->count('login_attempts', 'success = 0 AND DATE(attempted_at) = CURDATE()');
    $stats['failed_logins_total'] = db()->count('login_attempts', 'success = 0');
    
    // Statistiques OAuth
    $stats['oauth_users'] = db()->count('users', 'provider != "local" AND is_active = TRUE');
    $stats['google_users'] = db()->count('users', 'provider = "google" AND is_active = TRUE');
    $stats['facebook_users'] = db()->count('users', 'provider = "facebook" AND is_active = TRUE');
    $stats['microsoft_users'] = db()->count('users', 'provider = "microsoft" AND is_active = TRUE');
    
    return $stats;
}

function getServerInfo() {
    $info = [];
    
    // Informations PHP
    $info['php_version'] = PHP_VERSION;
    $info['php_memory_limit'] = ini_get('memory_limit');
    $info['php_max_execution_time'] = ini_get('max_execution_time');
    $info['php_upload_max_filesize'] = ini_get('upload_max_filesize');
    $info['php_post_max_size'] = ini_get('post_max_size');
    
    // Informations serveur
    $info['server_software'] = $_SERVER['SERVER_SOFTWARE'] ?? 'Inconnu';
    $info['server_name'] = $_SERVER['SERVER_NAME'] ?? 'Inconnu';
    $info['server_addr'] = $_SERVER['SERVER_ADDR'] ?? 'Inconnu';
    $info['server_port'] = $_SERVER['SERVER_PORT'] ?? 'Inconnu';
    
    // Base de données
    try {
        $dbVersion = db()->fetchColumn('SELECT VERSION()');
        $info['mysql_version'] = $dbVersion;
        
        // Taille de la base de données
        $dbName = $_ENV['DB_NAME'] ?? 'auth_system';
        $sizeQuery = "SELECT 
            ROUND(SUM(data_length + index_length) / 1024 / 1024, 2) as size_mb
            FROM information_schema.tables 
            WHERE table_schema = ?
            GROUP BY table_schema";
        
        $dbSize = db()->fetchColumn($sizeQuery, [$dbName]);
        $info['database_size'] = $dbSize ? $dbSize . ' MB' : 'Inconnu';
        
    } catch (Exception $e) {
        $info['mysql_version'] = 'Erreur de connexion';
        $info['database_size'] = 'Inconnu';
    }
    
    // Espace disque
    $info['disk_total_space'] = disk_total_space('/') ? 
        round(disk_total_space('/') / (1024 * 1024 * 1024), 2) . ' GB' : 'Inconnu';
    $info['disk_free_space'] = disk_free_space('/') ? 
        round(disk_free_space('/') / (1024 * 1024 * 1024), 2) . ' GB' : 'Inconnu';
    $info['disk_used_percent'] = disk_total_space('/') && disk_free_space('/') ? 
        round((1 - disk_free_space('/') / disk_total_space('/')) * 100, 2) . '%' : 'Inconnu';
    
    return $info;
}

function getRecentActivities($limit = 20) {
    $sql = "SELECT 
                al.*,
                u.username,
                u.email,
                u.role
            FROM activity_logs al
            LEFT JOIN users u ON al.user_id = u.id
            ORDER BY al.created_at DESC
            LIMIT ?";
    
    return db()->fetchAll($sql, [$limit]);
}

function getFailedLogins($hours = 24) {
    $sql = "SELECT 
                la.*,
                COUNT(*) as attempts,
                MIN(attempted_at) as first_attempt,
                MAX(attempted_at) as last_attempt
            FROM login_attempts la
            WHERE la.success = 0
            AND la.attempted_at >= DATE_SUB(NOW(), INTERVAL ? HOUR)
            GROUP BY la.ip_address, la.email
            HAVING attempts >= 3
            ORDER BY attempts DESC";
    
    return db()->fetchAll($sql, [$hours]);
}

function getActiveUsers() {
    $sql = "SELECT 
                u.id,
                u.username,
                u.email,
                u.role,
                u.last_login,
                u.last_activity,
                COUNT(DISTINCT us.id) as active_sessions,
                MAX(us.created_at) as latest_session
            FROM users u
            LEFT JOIN user_sessions us ON u.id = us.user_id AND us.expires_at > NOW()
            WHERE u.is_active = TRUE
            AND u.last_activity >= DATE_SUB(NOW(), INTERVAL 15 MINUTE)
            GROUP BY u.id
            ORDER BY u.last_activity DESC";
    
    return db()->fetchAll($sql);
}

function getSystemLogs($type = 'error', $limit = 50) {
    $logFile = '';
    switch ($type) {
        case 'error':
            $logFile = '../logs/error.log';
            break;
        case 'access':
            $logFile = '../logs/access.log';
            break;
        case 'security':
            $logFile = '../logs/security.log';
            break;
        default:
            $logFile = '../logs/error.log';
    }
    
    $logs = [];
    if (file_exists($logFile)) {
        $lines = file($logFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        $logs = array_slice(array_reverse($lines), 0, $limit);
    }
    
    return $logs;
}

// Traitement des actions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';
    $csrfToken = $_POST['csrf_token'] ?? '';
    
    if (!validateCsrfToken($csrfToken, 'monitoring')) {
        addFlash('error', 'Erreur de sécurité. Action non autorisée.');
    } else {
        switch ($action) {
            case 'clear_logs':
                $logType = $_POST['log_type'] ?? 'error';
                $logFile = "../logs/{$logType}.log";
                
                if (file_exists($logFile) && is_writable($logFile)) {
                    if (file_put_contents($logFile, '') !== false) {
                        addFlash('success', "Logs {$logType} effacés avec succès.");
                    } else {
                        addFlash('error', "Impossible d'effacer les logs {$logType}.");
                    }
                } else {
                    addFlash('error', "Fichier de logs {$logType} inaccessible.");
                }
                break;
                
            case 'block_ip':
                $ip = sanitize($_POST['ip_address'] ?? '');
                $reason = sanitize($_POST['block_reason'] ?? '');
                
                if (filter_var($ip, FILTER_VALIDATE_IP)) {
                    // Ajouter à la table des IPs bloquées
                    $sql = "INSERT INTO blocked_ips (ip_address, reason, blocked_by, expires_at) 
                            VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL 30 DAY))
                            ON DUPLICATE KEY UPDATE 
                            reason = ?, blocked_by = ?, expires_at = DATE_ADD(NOW(), INTERVAL 30 DAY)";
                    
                    db()->execute($sql, [$ip, $reason, $user['id'], $reason, $user['id']]);
                    
                    // Journaliser l'action
                    logAdminActivity($user['id'], 'block_ip', "IP {$ip} bloquée: {$reason}");
                    
                    addFlash('success', "IP {$ip} bloquée avec succès pour 30 jours.");
                } else {
                    addFlash('error', 'Adresse IP invalide.');
                }
                break;
                
            case 'terminate_session':
                $sessionId = intval($_POST['session_id'] ?? 0);
                $userId = intval($_POST['user_id'] ?? 0);
                
                if ($sessionId > 0) {
                    db()->execute(
                        "DELETE FROM user_sessions WHERE id = ?",
                        [$sessionId]
                    );
                    
                    logAdminActivity($user['id'], 'terminate_session', "Session {$sessionId} terminée");
                    addFlash('info', 'Session terminée avec succès.');
                } elseif ($userId > 0) {
                    db()->execute(
                        "DELETE FROM user_sessions WHERE user_id = ?",
                        [$userId]
                    );
                    
                    logAdminActivity($user['id'], 'terminate_all_sessions', "Toutes les sessions de l'utilisateur {$userId} terminées");
                    addFlash('info', "Toutes les sessions de l'utilisateur terminées.");
                }
                break;
                
            case 'cleanup_old_sessions':
                $deleted = db()->execute(
                    "DELETE FROM user_sessions WHERE expires_at < NOW()"
                );
                
                logAdminActivity($user['id'], 'cleanup_sessions', "{$deleted} sessions expirées nettoyées");
                addFlash('success', "{$deleted} sessions expirées nettoyées.");
                break;
                
            case 'send_test_email':
                $testEmail = sanitize($_POST['test_email'] ?? '', 'email');
                
                if (validateEmail($testEmail)) {
                    $subject = "Test email - Monitoring système";
                    $body = "Ceci est un email de test envoyé depuis le panel administrateur.<br><br>";
                    $body .= "Date: " . date('d/m/Y H:i:s') . "<br>";
                    $body .= "Serveur: " . $_SERVER['SERVER_NAME'] . "<br>";
                    $body .= "IP: " . $_SERVER['SERVER_ADDR'] . "<br><br>";
                    $body .= "Si vous recevez cet email, la configuration SMTP fonctionne correctement.";
                    
                    if (sendEmail($testEmail, $subject, $body)) {
                        addFlash('success', "Email de test envoyé à {$testEmail}.");
                    } else {
                        addFlash('error', "Échec de l'envoi de l'email de test.");
                    }
                } else {
                    addFlash('error', 'Adresse email de test invalide.');
                }
                break;
        }
    }
}

// Récupérer les données
$systemStats = getSystemStats();
$serverInfo = getServerInfo();
$recentActivities = getRecentActivities();
$failedLogins = getFailedLogins();
$activeUsers = getActiveUsers();
$errorLogs = getSystemLogs('error');
$accessLogs = getSystemLogs('access');
$securityLogs = getSystemLogs('security');

// Inclure l'en-tête HTML
$pageTitle = 'Monitoring Système';
include '../includes/header.php';
?>

<div class="container-fluid py-4">
    <!-- En-tête -->
    <div class="d-flex justify-content-between align-items-center mb-4">
        <h1 class="h3 mb-0">
            <i class="fas fa-tachometer-alt text-danger me-2"></i>Monitoring Système
        </h1>
        <div>
            <span class="badge bg-dark">
                <i class="fas fa-server me-1"></i>
                <?php echo htmlspecialchars($serverInfo['server_name']); ?>
            </span>
            <span class="badge bg-info ms-2">
                <i class="fas fa-database me-1"></i>
                <?php echo htmlspecialchars($serverInfo['mysql_version'] ?? 'MySQL'); ?>
            </span>
        </div>
    </div>
    
    <!-- Messages flash -->
    <?php echo displayFlashes(); ?>
    
    <!-- Statistiques système -->
    <div class="row mb-4">
        <div class="col-12">
            <div class="card shadow-sm">
                <div class="card-header bg-primary text-white">
                    <h5 class="mb-0"><i class="fas fa-chart-bar me-2"></i>Statistiques en temps réel</h5>
                </div>
                <div class="card-body">
                    <div class="row">
                        <!-- Utilisateurs -->
                        <div class="col-md-3 mb-3">
                            <div class="card border-primary">
                                <div class="card-body text-center">
                                    <h2 class="display-6 text-primary"><?php echo $systemStats['total_users']; ?></h2>
                                    <p class="card-text">Utilisateurs</p>
                                    <small class="text-muted">
                                        <i class="fas fa-user-check me-1"></i>
                                        <?php echo $systemStats['verified_users']; ?> vérifiés
                                    </small>
                                </div>
                            </div>
                        </div>
                        
                        <!-- Sessions actives -->
                        <div class="col-md-3 mb-3">
                            <div class="card border-info">
                                <div class="card-body text-center">
                                    <h2 class="display-6 text-info"><?php echo $systemStats['active_sessions']; ?></h2>
                                    <p class="card-text">Sessions actives</p>
                                    <small class="text-muted">
                                        <i class="fas fa-clock me-1"></i>
                                        <?php echo $systemStats['sessions_today']; ?> aujourd'hui
                                    </small>
                                </div>
                            </div>
                        </div>
                        
                        <!-- Échecs de connexion -->
                        <div class="col-md-3 mb-3">
                            <div class="card border-warning">
                                <div class="card-body text-center">
                                    <h2 class="display-6 text-warning"><?php echo $systemStats['failed_logins_today']; ?></h2>
                                    <p class="card-text">Échecs aujourd'hui</p>
                                    <small class="text-muted">
                                        <i class="fas fa-exclamation-triangle me-1"></i>
                                        <?php echo $systemStats['failed_logins_total']; ?> au total
                                    </small>
                                </div>
                            </div>
                        </div>
                        
                        <!-- OAuth -->
                        <div class="col-md-3 mb-3">
                            <div class="card border-success">
                                <div class="card-body text-center">
                                    <h2 class="display-6 text-success"><?php echo $systemStats['oauth_users']; ?></h2>
                                    <p class="card-text">Connexions OAuth</p>
                                    <small class="text-muted">
                                        <i class="fab fa-google me-1"></i> <?php echo $systemStats['google_users']; ?> |
                                        <i class="fab fa-facebook me-1"></i> <?php echo $systemStats['facebook_users']; ?> |
                                        <i class="fab fa-microsoft me-1"></i> <?php echo $systemStats['microsoft_users']; ?>
                                    </small>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Informations serveur et activités -->
    <div class="row mb-4">
        <!-- Informations serveur -->
        <div class="col-lg-4 mb-4">
            <div class="card shadow-sm">
                <div class="card-header bg-dark text-white">
                    <h5 class="mb-0"><i class="fas fa-server me-2"></i>Informations Serveur</h5>
                </div>
                <div class="card-body">
                    <div class="table-responsive">
                        <table class="table table-sm table-borderless">
                            <tbody>
                                <tr>
                                    <td><strong>PHP Version:</strong></td>
                                    <td><code><?php echo htmlspecialchars($serverInfo['php_version']); ?></code></td>
                                </tr>
                                <tr>
                                    <td><strong>Memory Limit:</strong></td>
                                    <td><?php echo htmlspecialchars($serverInfo['php_memory_limit']); ?></td>
                                </tr>
                                <tr>
                                    <td><strong>Upload Max:</strong></td>
                                    <td><?php echo htmlspecialchars($serverInfo['php_upload_max_filesize']); ?></td>
                                </tr>
                                <tr>
                                    <td><strong>MySQL Version:</strong></td>
                                    <td><code><?php echo htmlspecialchars($serverInfo['mysql_version']); ?></code></td>
                                </tr>
                                <tr>
                                    <td><strong>DB Size:</strong></td>
                                    <td><?php echo htmlspecialchars($serverInfo['database_size']); ?></td>
                                </tr>
                                <tr>
                                    <td><strong>Disk Usage:</strong></td>
                                    <td>
                                        <div class="progress" style="height: 10px;">
                                            <div class="progress-bar <?php 
                                                $percent = (float)str_replace('%', '', $serverInfo['disk_used_percent']);
                                                echo $percent > 90 ? 'bg-danger' : ($percent > 70 ? 'bg-warning' : 'bg-success');
                                            ?>" 
                                                 role="progressbar" 
                                                 style="width: <?php echo str_replace('%', '', $serverInfo['disk_used_percent']); ?>%">
                                            </div>
                                        </div>
                                        <small><?php echo htmlspecialchars($serverInfo['disk_used_percent']); ?> utilisé</small>
                                    </td>
                                </tr>
                                <tr>
                                    <td><strong>Free Space:</strong></td>
                                    <td><?php echo htmlspecialchars($serverInfo['disk_free_space']); ?></td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    
                    <div class="mt-3">
                        <button class="btn btn-sm btn-outline-primary" onclick="refreshServerInfo()">
                            <i class="fas fa-sync-alt me-1"></i>Actualiser
                        </button>
                        <button class="btn btn-sm btn-outline-info" data-bs-toggle="modal" data-bs-target="#emailTestModal">
                            <i class="fas fa-envelope me-1"></i>Tester email
                        </button>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Activités récentes -->
        <div class="col-lg-8 mb-4">
            <div class="card shadow-sm">
                <div class="card-header bg-info text-white">
                    <h5 class="mb-0"><i class="fas fa-history me-2"></i>Activités Récentes</h5>
                </div>
                <div class="card-body">
                    <div class="table-responsive" style="max-height: 300px; overflow-y: auto;">
                        <table class="table table-sm table-hover">
                            <thead>
                                <tr>
                                    <th>Date</th>
                                    <th>Utilisateur</th>
                                    <th>Action</th>
                                    <th>Description</th>
                                    <th>IP</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($recentActivities as $activity): ?>
                                <tr>
                                    <td>
                                        <small><?php echo date('H:i', strtotime($activity['created_at'])); ?></small>
                                    </td>
                                    <td>
                                        <?php if ($activity['user_id']): ?>
                                            <span class="badge bg-primary">
                                                <?php echo htmlspecialchars($activity['username']); ?>
                                            </span>
                                        <?php else: ?>
                                            <span class="badge bg-secondary">Système</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <span class="badge bg-<?php 
                                            echo match($activity['action']) {
                                                'admin_login', 'user_login' => 'success',
                                                'block_ip', 'terminate_session' => 'danger',
                                                'password_change', 'profile_update' => 'info',
                                                default => 'secondary'
                                            };
                                        ?>">
                                            <?php echo htmlspecialchars($activity['action']); ?>
                                        </span>
                                    </td>
                                    <td>
                                        <small><?php echo truncate($activity['description'], 40); ?></small>
                                    </td>
                                    <td>
                                        <small><code><?php echo htmlspecialchars($activity['ip_address']); ?></code></small>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                    
                    <div class="mt-3">
                        <button class="btn btn-sm btn-outline-info" onclick="loadMoreActivities()">
                            <i class="fas fa-plus me-1"></i>Charger plus
                        </button>
                        <button class="btn btn-sm btn-outline-danger" data-bs-toggle="modal" data-bs-target="#clearLogsModal">
                            <i class="fas fa-trash-alt me-1"></i>Effacer les logs
                        </button>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Utilisateurs actifs et tentatives échouées -->
    <div class="row mb-4">
        <!-- Utilisateurs actifs -->
        <div class="col-lg-6 mb-4">
            <div class="card shadow-sm">
                <div class="card-header bg-success text-white">
                    <h5 class="mb-0">
                        <i class="fas fa-users me-2"></i>Utilisateurs Actifs
                        <span class="badge bg-light text-dark ms-2"><?php echo count($activeUsers); ?></span>
                    </h5>
                </div>
                <div class="card-body">
                    <div class="table-responsive" style="max-height: 300px; overflow-y: auto;">
                        <table class="table table-sm">
                            <thead>
                                <tr>
                                    <th>Utilisateur</th>
                                    <th>Rôle</th>
                                    <th>Sessions</th>
                                    <th>Dernière activité</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($activeUsers as $activeUser): ?>
                                <tr>
                                    <td>
                                        <strong><?php echo htmlspecialchars($activeUser['username']); ?></strong><br>
                                        <small class="text-muted"><?php echo htmlspecialchars($activeUser['email']); ?></small>
                                    </td>
                                    <td>
                                        <span class="badge bg-<?php echo $activeUser['role'] === 'admin' ? 'danger' : 'primary'; ?>">
                                            <?php echo htmlspecialchars($activeUser['role']); ?>
                                        </span>
                                    </td>
                                    <td>
                                        <span class="badge bg-info"><?php echo $activeUser['active_sessions']; ?></span>
                                    </td>
                                    <td>
                                        <small><?php echo $activeUser['last_activity'] ? 
                                            date('H:i:s', strtotime($activeUser['last_activity'])) : 'N/A'; ?></small>
                                    </td>
                                    <td>
                                        <form method="POST" action="" class="d-inline" onsubmit="return confirm('Terminer toutes les sessions de cet utilisateur ?');">
                                            <?php echo csrfField('monitoring'); ?>
                                            <input type="hidden" name="action" value="terminate_session">
                                            <input type="hidden" name="user_id" value="<?php echo $activeUser['id']; ?>">
                                            <button type="submit" class="btn btn-sm btn-outline-danger" title="Terminer toutes les sessions">
                                                <i class="fas fa-sign-out-alt"></i>
                                            </button>
                                        </form>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Tentatives échouées -->
        <div class="col-lg-6 mb-4">
            <div class="card shadow-sm">
                <div class="card-header bg-warning text-dark">
                    <h5 class="mb-0">
                        <i class="fas fa-exclamation-triangle me-2"></i>Tentatives Échouées (24h)
                        <span class="badge bg-light text-dark ms-2"><?php echo count($failedLogins); ?></span>
                    </h5>
                </div>
                <div class="card-body">
                    <div class="table-responsive" style="max-height: 300px; overflow-y: auto;">
                        <table class="table table-sm">
                            <thead>
                                <tr>
                                    <th>IP</th>
                                    <th>Email</th>
                                    <th>Tentatives</th>
                                    <th>Première</th>
                                    <th>Dernière</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($failedLogins as $failed): ?>
                                <tr class="<?php echo $failed['attempts'] >= 10 ? 'table-danger' : 'table-warning'; ?>">
                                    <td>
                                        <code><?php echo htmlspecialchars($failed['ip_address']); ?></code>
                                    </td>
                                    <td>
                                        <small><?php echo htmlspecialchars($failed['email']); ?></small>
                                    </td>
                                    <td>
                                        <span class="badge bg-<?php echo $failed['attempts'] >= 10 ? 'danger' : 'warning'; ?>">
                                            <?php echo $failed['attempts']; ?>
                                        </span>
                                    </td>
                                    <td>
                                        <small><?php echo date('H:i', strtotime($failed['first_attempt'])); ?></small>
                                    </td>
                                    <td>
                                        <small><?php echo date('H:i', strtotime($failed['last_attempt'])); ?></small>
                                    </td>
                                    <td>
                                        <button class="btn btn-sm btn-outline-danger" 
                                                data-bs-toggle="modal" 
                                                data-bs-target="#blockIpModal"
                                                data-ip="<?php echo htmlspecialchars($failed['ip_address']); ?>"
                                                onclick="setIpToBlock('<?php echo htmlspecialchars($failed['ip_address']); ?>')">
                                            <i class="fas fa-ban"></i>
                                        </button>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                    
                    <?php if (empty($failedLogins)): ?>
                    <div class="text-center py-3">
                        <i class="fas fa-check-circle text-success fa-2x mb-2"></i>
                        <p class="text-muted mb-0">Aucune tentative échouée suspecte</p>
                    </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Logs système -->
    <div class="row">
        <!-- Logs d'erreur -->
        <div class="col-lg-4 mb-4">
            <div class="card shadow-sm">
                <div class="card-header bg-danger text-white">
                    <h5 class="mb-0">
                        <i class="fas fa-bug me-2"></i>Logs d'Erreur
                        <span class="badge bg-light text-dark ms-2"><?php echo count($errorLogs); ?></span>
                    </h5>
                </div>
                <div class="card-body">
                    <div class="log-container" style="max-height: 200px; overflow-y: auto; font-family: monospace; font-size: 12px;">
                        <?php if (!empty($errorLogs)): ?>
                            <?php foreach ($errorLogs as $log): ?>
                            <div class="log-entry border-bottom py-1">
                                <small class="text-danger"><?php echo htmlspecialchars($log); ?></small>
                            </div>
                            <?php endforeach; ?>
                        <?php else: ?>
                            <div class="text-center py-3">
                                <i class="fas fa-check text-success"></i>
                                <p class="text-muted mb-0">Aucune erreur récente</p>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Logs d'accès -->
        <div class="col-lg-4 mb-4">
            <div class="card shadow-sm">
                <div class="card-header bg-primary text-white">
                    <h5 class="mb-0">
                        <i class="fas fa-sign-in-alt me-2"></i>Logs d'Accès
                        <span class="badge bg-light text-dark ms-2"><?php echo count($accessLogs); ?></span>
                    </h5>
                </div>
                <div class="card-body">
                    <div class="log-container" style="max-height: 200px; overflow-y: auto; font-family: monospace; font-size: 12px;">
                        <?php if (!empty($accessLogs)): ?>
                            <?php foreach ($accessLogs as $log): ?>
                            <div class="log-entry border-bottom py-1">
                                <small><?php echo htmlspecialchars($log); ?></small>
                            </div>
                            <?php endforeach; ?>
                        <?php else: ?>
                            <div class="text-center py-3">
                                <i class="fas fa-check text-success"></i>
                                <p class="text-muted mb-0">Aucun log d'accès récent</p>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Logs de sécurité -->
        <div class="col-lg-4 mb-4">
            <div class="card shadow-sm">
                <div class="card-header bg-dark text-white">
                    <h5 class="mb-0">
                        <i class="fas fa-shield-alt me-2"></i>Logs de Sécurité
                        <span class="badge bg-light text-dark ms-2"><?php echo count($securityLogs); ?></span>
                    </h5>
                </div>
                <div class="card-body">
                    <div class="log-container" style="max-height: 200px; overflow-y: auto; font-family: monospace; font-size: 12px;">
                        <?php if (!empty($securityLogs)): ?>
                            <?php foreach ($securityLogs as $log): ?>
                            <div class="log-entry border-bottom py-1">
                                <small class="text-warning"><?php echo htmlspecialchars($log); ?></small>
                            </div>
                            <?php endforeach; ?>
                        <?php else: ?>
                            <div class="text-center py-3">
                                <i class="fas fa-check text-success"></i>
                                <p class="text-muted mb-0">Aucune alerte de sécurité</p>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Actions système -->
    <div class="row">
        <div class="col-12">
            <div class="card shadow-sm">
                <div class="card-header bg-secondary text-white">
                    <h5 class="mb-0"><i class="fas fa-cogs me-2"></i>Actions Système</h5>
                </div>
                <div class="card-body">
                    <div class="row">
                        <div class="col-md-3 mb-3">
                            <form method="POST" action="" onsubmit="return confirm('Nettoyer toutes les sessions expirées ?');">
                                <?php echo csrfField('monitoring'); ?>
                                <input type="hidden" name="action" value="cleanup_old_sessions">
                                <button type="submit" class="btn btn-outline-info w-100">
                                    <i class="fas fa-broom me-2"></i>Nettoyer sessions
                                </button>
                            </form>
                        </div>
                        <div class="col-md-3 mb-3">
                            <form method="POST" action="" onsubmit="return confirm('Effacer les logs d\'erreur ?');">
                                <?php echo csrfField('monitoring'); ?>
                                <input type="hidden" name="action" value="clear_logs">
                                <input type="hidden" name="log_type" value="error">
                                <button type="submit" class="btn btn-outline-danger w-100">
                                    <i class="fas fa-trash me-2"></i>Effacer logs erreur
                                </button>
                            </form>
                        </div>
                        <div class="col-md-3 mb-3">
                            <button class="btn btn-outline-warning w-100" onclick="refreshMonitoring()">
                                <i class="fas fa-sync-alt me-2"></i>Actualiser monitoring
                            </button>
                        </div>
                        <div class="col-md-3 mb-3">
                            <a href="dashboard.php" class="btn btn-outline-primary w-100">
                                <i class="fas fa-tachometer-alt me-2"></i>Tableau de bord
                            </a>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Modal pour bloquer une IP -->
<div class="modal fade" id="blockIpModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header bg-danger text-white">
                <h5 class="modal-title">
                    <i class="fas fa-ban me-2"></i>Bloquer une adresse IP
                </h5>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <form method="POST" action="" id="blockIpForm">
                <?php echo csrfField('monitoring'); ?>
                <input type="hidden" name="action" value="block_ip">
                
                <div class="modal-body">
                    <div class="mb-3">
                        <label for="block_ip_address" class="form-label">Adresse IP à bloquer *</label>
                        <input type="text" 
                               class="form-control" 
                               id="block_ip_address" 
                               name="ip_address"
                               required
                               pattern="^([0-9]{1,3}\.){3}[0-9]{1,3}$">
                        <small class="form-text text-muted">Format: 192.168.1.1</small>
                    </div>
                    
                    <div class="mb-3">
                        <label for="block_reason" class="form-label">Raison du blocage *</label>
                        <textarea class="form-control" 
                                  id="block_reason" 
                                  name="block_reason"
                                  rows="3"
                                  required
                                  placeholder="Ex: Tentatives répétées de connexion échouées"></textarea>
                    </div>
                    
                    <div class="alert alert-warning">
                        <i class="fas fa-exclamation-triangle me-2"></i>
                        Cette IP sera bloquée pendant 30 jours. L'action sera journalisée.
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-danger">
                        <i class="fas fa-ban me-2"></i>Bloquer l'IP
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>

<!-- Modal pour effacer les logs -->
<div class="modal fade" id="clearLogsModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header bg-warning text-dark">
                <h5 class="modal-title">
                    <i class="fas fa-trash-alt me-2"></i>Effacer les logs
                </h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <form method="POST" action="" id="clearLogsForm">
                <?php echo csrfField('monitoring'); ?>
                <input type="hidden" name="action" value="clear_logs">
                
                <div class="modal-body">
                    <div class="mb-3">
                        <label for="log_type" class="form-label">Type de logs à effacer *</label>
                        <select class="form-select" id="log_type" name="log_type" required>
                            <option value="error">Logs d'erreur</option>
                            <option value="access">Logs d'accès</option>
                            <option value="security">Logs de sécurité</option>
                        </select>
                    </div>
                    
                    <div class="alert alert-danger">
                        <i class="fas fa-exclamation-circle me-2"></i>
                        <strong>Attention :</strong> Cette action est irréversible. Tous les logs seront définitivement effacés.
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-warning">
                        <i class="fas fa-trash-alt me-2"></i>Effacer les logs
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>

<!-- Modal pour tester les emails -->
<div class="modal fade" id="emailTestModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header bg-info text-white">
                <h5 class="modal-title">
                    <i class="fas fa-envelope me-2"></i>Tester la configuration email
                </h5>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <form method="POST" action="" id="emailTestForm">
                <?php echo csrfField('monitoring'); ?>
                <input type="hidden" name="action" value="send_test_email">
                
                <div class="modal-body">
                    <div class="mb-3">
                        <label for="test_email" class="form-label">Email de test *</label>
                        <input type="email" 
                               class="form-control" 
                               id="test_email" 
                               name="test_email"
                               value="<?php echo htmlspecialchars($user['email']); ?>"
                               required>
                        <small class="form-text text-muted">
                            Un email de test sera envoyé à cette adresse
                        </small>
                    </div>
                    
                    <div class="alert alert-info">
                        <i class="fas fa-info-circle me-2"></i>
                        Vérifiez votre boîte de réception (et spam) après l'envoi.
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-info">
                        <i class="fas fa-paper-plane me-2"></i>Envoyer l'email de test
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
// Actualiser les informations serveur
function refreshServerInfo() {
    fetch('?refresh=true')
        .then(response => response.text())
        .then(data => {
            // Recharger la page
            location.reload();
        })
        .catch(error => {
            console.error('Error:', error);
            alert('Erreur lors de l\'actualisation');
        });
}

// Charger plus d'activités
function loadMoreActivities() {
    const tableBody = document.querySelector('.table tbody');
    const currentCount = tableBody.querySelectorAll('tr').length;
    
    fetch(`?load_more_activities=${currentCount + 10}`)
        .then(response => response.json())
        .then(data => {
            if (data.activities && data.activities.length > 0) {
                // Ajouter les nouvelles activités
                data.activities.forEach(activity => {
                    const row = document.createElement('tr');
                    row.innerHTML = `
                        <td><small>${activity.time}</small></td>
                        <td><span class="badge bg-primary">${activity.username}</span></td>
                        <td><span class="badge bg-${activity.badge}">${activity.action}</span></td>
                        <td><small>${activity.description}</small></td>
                        <td><small><code>${activity.ip}</code></small></td>
                    `;
                    tableBody.appendChild(row);
                });
            } else {
                alert('Aucune autre activité à charger');
            }
        })
        .catch(error => {
            console.error('Error:', error);
            alert('Erreur lors du chargement des activités');
        });
}

// Définir l'IP à bloquer
function setIpToBlock(ip) {
    document.getElementById('block_ip_address').value = ip;
    document.getElementById('block_reason').value = `Tentatives répétées de connexion échouées depuis l'adresse ${ip}`;
}

// Actualiser le monitoring
function refreshMonitoring() {
    const buttons = document.querySelectorAll('button');
    buttons.forEach(btn => btn.disabled = true);
    
    // Afficher un indicateur de chargement
    const loadingIndicator = document.createElement('div');
    loadingIndicator.className = 'position-fixed top-50 start-50 translate-middle';
    loadingIndicator.innerHTML = `
        <div class="text-center">
            <div class="spinner-border text-primary" role="status">
                <span class="visually-hidden">Chargement...</span>
            </div>
            <p class="mt-2">Actualisation du monitoring...</p>
        </div>
    `;
    document.body.appendChild(loadingIndicator);
    
    setTimeout(() => {
        location.reload();
    }, 1000);
}

// Auto-refresh toutes les 60 secondes
let autoRefreshInterval = null;
function toggleAutoRefresh() {
    if (autoRefreshInterval) {
        clearInterval(autoRefreshInterval);
        autoRefreshInterval = null;
        document.getElementById('autoRefreshBtn').textContent = 'Activer auto-refresh';
        document.getElementById('autoRefreshBtn').className = 'btn btn-sm btn-outline-success';
    } else {
        autoRefreshInterval = setInterval(() => {
            refreshMonitoring();
        }, 60000); // 60 secondes
        document.getElementById('autoRefreshBtn').textContent = 'Désactiver auto-refresh';
        document.getElementById('autoRefreshBtn').className = 'btn btn-sm btn-outline-danger';
    }
}

// Recherche dans les logs
function searchInLogs(type, query) {
    const logs = document.querySelectorAll(`.log-container .log-entry`);
    logs.forEach(log => {
        const text = log.textContent.toLowerCase();
        if (text.includes(query.toLowerCase())) {
            log.style.backgroundColor = '#fff3cd';
            log.scrollIntoView({ behavior: 'smooth', block: 'center' });
        } else {
            log.style.backgroundColor = '';
        }
    });
}

// Filtrer les logs par date
function filterLogsByDate(type, hours) {
    // Implémentation pour filtrer les logs par période
    console.log(`Filtrer ${type} logs pour les ${hours} dernières heures`);
    // Vous pouvez ajouter une requête AJAX ici
}

// Initialiser la page
document.addEventListener('DOMContentLoaded', function() {
    // Ajouter un bouton auto-refresh
    const header = document.querySelector('.d-flex.justify-content-between');
    const autoRefreshBtn = document.createElement('button');
    autoRefreshBtn.id = 'autoRefreshBtn';
    autoRefreshBtn.className = 'btn btn-sm btn-outline-success';
    autoRefreshBtn.innerHTML = '<i class="fas fa-sync-alt me-1"></i>Activer auto-refresh';
    autoRefreshBtn.onclick = toggleAutoRefresh;
    header.appendChild(autoRefreshBtn);
    
    // Ajouter une recherche aux logs
    const logContainers = document.querySelectorAll('.log-container');
    logContainers.forEach(container => {
        const searchBox = document.createElement('div');
        searchBox.className = 'input-group input-group-sm mb-2';
        searchBox.innerHTML = `
            <input type="text" class="form-control" placeholder="Rechercher...">
            <button class="btn btn-outline-secondary" type="button">
                <i class="fas fa-search"></i>
            </button>
        `;
        container.parentNode.insertBefore(searchBox, container);
        
        const input = searchBox.querySelector('input');
        const button = searchBox.querySelector('button');
        
        button.addEventListener('click', () => {
            const type = container.parentNode.parentNode.querySelector('.card-header h5').textContent;
            searchInLogs(type, input.value);
        });
        
        input.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                const type = container.parentNode.parentNode.querySelector('.card-header h5').textContent;
                searchInLogs(type, input.value);
            }
        });
    });
    
    // Ajouter des tooltips
    const tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });
    
    // Initialiser les modals
    const blockIpModal = new bootstrap.Modal(document.getElementById('blockIpModal'));
    const clearLogsModal = new bootstrap.Modal(document.getElementById('clearLogsModal'));
    const emailTestModal = new bootstrap.Modal(document.getElementById('emailTestModal'));
});

// Validation des formulaires
document.getElementById('blockIpForm').addEventListener('submit', function(e) {
    const ip = document.getElementById('block_ip_address').value;
    const ipPattern = /^([0-9]{1,3}\.){3}[0-9]{1,3}$/;
    
    if (!ipPattern.test(ip)) {
        e.preventDefault();
        alert('Adresse IP invalide. Format attendu: 192.168.1.1');
        return false;
    }
    
    return true;
});

document.getElementById('emailTestForm').addEventListener('submit', function(e) {
    const email = document.getElementById('test_email').value;
    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    
    if (!emailPattern.test(email)) {
        e.preventDefault();
        alert('Adresse email invalide.');
        return false;
    }
    
    return true;
});
</script>

<?php
// Inclure le pied de page
include '../includes/footer.php';
?>
