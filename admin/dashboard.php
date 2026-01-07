<?php
// admin/dashboard.php
require_once '../includes/config.php';
require_once '../includes/functions.php';

// Vérifier la connexion et le rôle administrateur
requireLogin();
$user = getUser();

if (!$user || $user['role'] !== 'admin') {
    addFlash('error', 'Accès non autorisé. Réservé aux administrateurs.');
    redirect('login.php');
}

// Fonctions pour le tableau de bord admin
function getAdminStats() {
    $stats = [];
    
    // Statistiques générales
    $stats['total_users'] = db()->count('users', 'is_active = TRUE');
    $stats['new_users_today'] = db()->count('users', 'DATE(created_at) = CURDATE() AND is_active = TRUE');
    $stats['new_users_week'] = db()->count('users', 'created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY) AND is_active = TRUE');
    
    // Statistiques d'activité
    $stats['active_today'] = db()->count('users', 'last_activity >= DATE_SUB(NOW(), INTERVAL 1 DAY) AND is_active = TRUE');
    $stats['active_sessions'] = db()->count('user_sessions', 'expires_at > NOW()');
    
    // Statistiques de sécurité
    $stats['failed_logins_today'] = db()->count('login_attempts', 'success = 0 AND DATE(attempted_at) = CURDATE()');
    $stats['blocked_ips'] = db()->count('blocked_ips', 'expires_at > NOW()');
    
    // Statistiques par rôle
    $stats['admin_users'] = db()->count('users', 'role = "admin" AND is_active = TRUE');
    $stats['moderator_users'] = db()->count('users', 'role = "moderator" AND is_active = TRUE');
    $stats['regular_users'] = db()->count('users', 'role = "user" AND is_active = TRUE');
    
    // Statistiques par provider
    $stats['local_users'] = db()->count('users', 'provider = "local" AND is_active = TRUE');
    $stats['oauth_users'] = db()->count('users', 'provider != "local" AND is_active = TRUE');
    
    return $stats;
}

function getRecentRegistrations($limit = 10) {
    $sql = "SELECT 
                id, username, email, provider, role, 
                created_at, email_verified, last_login
            FROM users 
            WHERE is_active = TRUE
            ORDER BY created_at DESC 
            LIMIT ?";
    
    return db()->fetchAll($sql, [$limit]);
}

function getUserGrowthData($days = 30) {
    $sql = "SELECT 
                DATE(created_at) as date,
                COUNT(*) as new_users
            FROM users 
            WHERE created_at >= DATE_SUB(NOW(), INTERVAL ? DAY)
            AND is_active = TRUE
            GROUP BY DATE(created_at)
            ORDER BY date";
    
    return db()->fetchAll($sql, [$days]);
}

function getSystemAlerts() {
    $alerts = [];
    
    // Vérifier les logs d'erreur récents
    $errorLog = '../logs/error.log';
    if (file_exists($errorLog) && filesize($errorLog) > 1048576) { // 1MB
        $alerts[] = [
            'type' => 'warning',
            'message' => 'Les logs d\'erreur dépassent 1MB',
            'icon' => 'fas fa-exclamation-triangle'
        ];
    }
    
    // Vérifier l'espace disque
    $freeSpace = disk_free_space('/');
    $totalSpace = disk_total_space('/');
    if ($freeSpace && $totalSpace) {
        $percentFree = ($freeSpace / $totalSpace) * 100;
        if ($percentFree < 10) {
            $alerts[] = [
                'type' => 'danger',
                'message' => 'Espace disque critique: ' . round($percentFree, 2) . '% libre',
                'icon' => 'fas fa-hdd'
            ];
        } elseif ($percentFree < 20) {
            $alerts[] = [
                'type' => 'warning',
                'message' => 'Espace disque faible: ' . round($percentFree, 2) . '% libre',
                'icon' => 'fas fa-hdd'
            ];
        }
    }
    
    // Vérifier les IPs bloquées expirant bientôt
    $expiringSoon = db()->count('blocked_ips', 'expires_at BETWEEN NOW() AND DATE_ADD(NOW(), INTERVAL 1 DAY)');
    if ($expiringSoon > 0) {
        $alerts[] = [
            'type' => 'info',
            'message' => $expiringSoon . ' IP(s) bloquée(s) expire(nt) dans 24h',
            'icon' => 'fas fa-ban'
        ];
    }
    
    return $alerts;
}

// Récupérer les données
$adminStats = getAdminStats();
$recentRegistrations = getRecentRegistrations();
$userGrowth = getUserGrowthData();
$systemAlerts = getSystemAlerts();

// Inclure l'en-tête HTML
$pageTitle = 'Tableau de bord Administrateur';
include '../includes/header.php';
?>

<div class="container-fluid py-4">
    <!-- En-tête -->
    <div class="d-flex justify-content-between align-items-center mb-4">
        <div>
            <h1 class="h3 mb-0">
                <i class="fas fa-tachometer-alt text-danger me-2"></i>Tableau de bord
            </h1>
            <p class="text-muted mb-0">Panel d'administration - Bienvenue <?php echo htmlspecialchars($user['username']); ?></p>
        </div>
        <div>
            <div class="btn-group">
                <a href="monitoring.php" class="btn btn-outline-primary">
                    <i class="fas fa-chart-line me-2"></i>Monitoring
                </a>
                <a href="users.php" class="btn btn-outline-success">
                    <i class="fas fa-users me-2"></i>Utilisateurs
                </a>
                <a href="settings.php" class="btn btn-outline-warning">
                    <i class="fas fa-cog me-2"></i>Paramètres
                </a>
            </div>
        </div>
    </div>
    
    <!-- Alertes système -->
    <?php if (!empty($systemAlerts)): ?>
    <div class="row mb-4">
        <div class="col-12">
            <div class="card shadow-sm border-0">
                <div class="card-header bg-warning text-dark">
                    <h5 class="mb-0">
                        <i class="fas fa-bell me-2"></i>Alertes Système
                        <span class="badge bg-dark ms-2"><?php echo count($systemAlerts); ?></span>
                    </h5>
                </div>
                <div class="card-body">
                    <div class="row">
                        <?php foreach ($systemAlerts as $alert): ?>
                        <div class="col-md-4 mb-3">
                            <div class="alert alert-<?php echo $alert['type']; ?> d-flex align-items-center">
                                <i class="<?php echo $alert['icon']; ?> fa-lg me-3"></i>
                                <div class="flex-grow-1">
                                    <?php echo htmlspecialchars($alert['message']); ?>
                                </div>
                            </div>
                        </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            </div>
        </div>
    </div>
    <?php endif; ?>
    
    <!-- Statistiques principales -->
    <div class="row mb-4">
        <!-- Utilisateurs -->
        <div class="col-xl-3 col-md-6 mb-4">
            <div class="card border-left-primary shadow h-100 py-2">
                <div class="card-body">
                    <div class="row no-gutters align-items-center">
                        <div class="col mr-2">
                            <div class="text-xs font-weight-bold text-primary text-uppercase mb-1">
                                Utilisateurs totaux
                            </div>
                            <div class="h5 mb-0 font-weight-bold text-gray-800">
                                <?php echo $adminStats['total_users']; ?>
                            </div>
                            <div class="mt-2 mb-0">
                                <span class="text-success mr-2">
                                    <i class="fas fa-arrow-up"></i> <?php echo $adminStats['new_users_today']; ?>
                                </span>
                                <span class="text-nowrap">Aujourd'hui</span>
                            </div>
                        </div>
                        <div class="col-auto">
                            <i class="fas fa-users fa-2x text-gray-300"></i>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Sessions actives -->
        <div class="col-xl-3 col-md-6 mb-4">
            <div class="card border-left-success shadow h-100 py-2">
                <div class="card-body">
                    <div class="row no-gutters align-items-center">
                        <div class="col mr-2">
                            <div class="text-xs font-weight-bold text-success text-uppercase mb-1">
                                Sessions actives
                            </div>
                            <div class="h5 mb-0 font-weight-bold text-gray-800">
                                <?php echo $adminStats['active_sessions']; ?>
                            </div>
                            <div class="mt-2 mb-0">
                                <span class="text-info">
                                    <i class="fas fa-user-check"></i> <?php echo $adminStats['active_today']; ?>
                                </span>
                                <span class="text-nowrap">Actifs aujourd'hui</span>
                            </div>
                        </div>
                        <div class="col-auto">
                            <i class="fas fa-desktop fa-2x text-gray-300"></i>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Échecs de connexion -->
        <div class="col-xl-3 col-md-6 mb-4">
            <div class="card border-left-warning shadow h-100 py-2">
                <div class="card-body">
                    <div class="row no-gutters align-items-center">
                        <div class="col mr-2">
                            <div class="text-xs font-weight-bold text-warning text-uppercase mb-1">
                                Échecs de connexion
                            </div>
                            <div class="h5 mb-0 font-weight-bold text-gray-800">
                                <?php echo $adminStats['failed_logins_today']; ?>
                            </div>
                            <div class="mt-2 mb-0">
                                <span class="text-danger">
                                    <i class="fas fa-exclamation-triangle"></i> <?php echo $adminStats['blocked_ips']; ?>
                                </span>
                                <span class="text-nowrap">IPs bloquées</span>
                            </div>
                        </div>
                        <div class="col-auto">
                            <i class="fas fa-shield-alt fa-2x text-gray-300"></i>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Nouveaux utilisateurs -->
        <div class="col-xl-3 col-md-6 mb-4">
            <div class="card border-left-info shadow h-100 py-2">
                <div class="card-body">
                    <div class="row no-gutters align-items-center">
                        <div class="col mr-2">
                            <div class="text-xs font-weight-bold text-info text-uppercase mb-1">
                                Nouveaux (7 jours)
                            </div>
                            <div class="h5 mb-0 font-weight-bold text-gray-800">
                                <?php echo $adminStats['new_users_week']; ?>
                            </div>
                            <div class="mt-2 mb-0">
                                <span class="text-primary">
                                    <i class="fas fa-chart-line"></i> +<?php echo round(($adminStats['new_users_week'] / max(1, $adminStats['total_users'])) * 100, 1); ?>%
                                </span>
                                <span class="text-nowrap">Croissance</span>
                            </div>
                        </div>
                        <div class="col-auto">
                            <i class="fas fa-user-plus fa-2x text-gray-300"></i>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Graphiques et répartitions -->
    <div class="row mb-4">
        <!-- Répartition par rôle -->
        <div class="col-xl-4 col-lg-6 mb-4">
            <div class="card shadow-sm">
                <div class="card-header bg-primary text-white">
                    <h5 class="mb-0"><i class="fas fa-user-tag me-2"></i>Répartition par rôle</h5>
                </div>
                <div class="card-body">
                    <canvas id="roleChart" height="250"></canvas>
                    <div class="mt-3 text-center">
                        <div class="row">
                            <div class="col-4">
                                <span class="badge bg-danger">Admin</span>
                                <h5 class="mt-1"><?php echo $adminStats['admin_users']; ?></h5>
                            </div>
                            <div class="col-4">
                                <span class="badge bg-warning">Modérateur</span>
                                <h5 class="mt-1"><?php echo $adminStats['moderator_users']; ?></h5>
                            </div>
                            <div class="col-4">
                                <span class="badge bg-primary">Utilisateur</span>
                                <h5 class="mt-1"><?php echo $adminStats['regular_users']; ?></h5>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Répartition par méthode d'authentification -->
        <div class="col-xl-4 col-lg-6 mb-4">
            <div class="card shadow-sm">
                <div class="card-header bg-success text-white">
                    <h5 class="mb-0"><i class="fas fa-sign-in-alt me-2"></i>Méthode d'authentification</h5>
                </div>
                <div class="card-body">
                    <canvas id="authMethodChart" height="250"></canvas>
                    <div class="mt-3 text-center">
                        <div class="row">
                            <div class="col-6">
                                <span class="badge bg-info">Local</span>
                                <h5 class="mt-1"><?php echo $adminStats['local_users']; ?></h5>
                            </div>
                            <div class="col-6">
                                <span class="badge bg-success">OAuth</span>
                                <h5 class="mt-1"><?php echo $adminStats['oauth_users']; ?></h5>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Inscriptions récentes -->
        <div class="col-xl-4 col-lg-12 mb-4">
            <div class="card shadow-sm">
                <div class="card-header bg-info text-white">
                    <h5 class="mb-0"><i class="fas fa-history me-2"></i>Inscriptions récentes</h5>
                </div>
                <div class="card-body">
                    <div class="table-responsive" style="max-height: 300px; overflow-y: auto;">
                        <table class="table table-sm">
                            <thead>
                                <tr>
                                    <th>Utilisateur</th>
                                    <th>Méthode</th>
                                    <th>Date</th>
                                    <th>Statut</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($recentRegistrations as $registration): ?>
                                <tr>
                                    <td>
                                        <strong><?php echo htmlspecialchars($registration['username']); ?></strong><br>
                                        <small class="text-muted"><?php echo htmlspecialchars($registration['email']); ?></small>
                                    </td>
                                    <td>
                                        <span class="badge bg-<?php echo $registration['provider'] === 'local' ? 'info' : 'success'; ?>">
                                            <?php echo htmlspecialchars($registration['provider']); ?>
                                        </span>
                                    </td>
                                    <td>
                                        <small><?php echo date('d/m H:i', strtotime($registration['created_at'])); ?></small>
                                    </td>
                                    <td>
                                        <?php if ($registration['email_verified']): ?>
                                            <span class="badge bg-success">
                                                <i class="fas fa-check"></i>
                                            </span>
                                        <?php else: ?>
                                            <span class="badge bg-warning">
                                                <i class="fas fa-clock"></i>
                                            </span>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Actions rapides -->
    <div class="row">
        <div class="col-12">
            <div class="card shadow-sm">
                <div class="card-header bg-dark text-white">
                    <h5 class="mb-0"><i class="fas fa-bolt me-2"></i>Actions rapides</h5>
                </div>
                <div class="card-body">
                    <div class="row">
                        <div class="col-md-3 col-6 mb-3">
                            <a href="users.php?action=create" class="btn btn-outline-primary w-100">
                                <i class="fas fa-user-plus me-2"></i>Créer utilisateur
                            </a>
                        </div>
                        <div class="col-md-3 col-6 mb-3">
                            <a href="monitoring.php" class="btn btn-outline-info w-100">
                                <i class="fas fa-chart-line me-2"></i>Voir monitoring
                            </a>
                        </div>
                        <div class="col-md-3 col-6 mb-3">
                            <a href="logs.php" class="btn btn-outline-warning w-100">
                                <i class="fas fa-clipboard-list me-2"></i>Voir les logs
                            </a>
                        </div>
                        <div class="col-md-3 col-6 mb-3">
                            <a href="settings.php" class="btn btn-outline-success w-100">
                                <i class="fas fa-cog me-2"></i>Paramètres
                            </a>
                        </div>
                    </div>
                    
                    <div class="row mt-3">
                        <div class="col-md-3 col-6 mb-3">
                            <button class="btn btn-outline-danger w-100" onclick="clearSystemCache()">
                                <i class="fas fa-broom me-2"></i>Vider le cache
                            </button>
                        </div>
                        <div class="col-md-3 col-6 mb-3">
                            <button class="btn btn-outline-secondary w-100" onclick="backupDatabase()">
                                <i class="fas fa-database me-2"></i>Sauvegarde BD
                            </button>
                        </div>
                        <div class="col-md-3 col-6 mb-3">
                            <button class="btn btn-outline-dark w-100" onclick="sendSystemReport()">
                                <i class="fas fa-envelope me-2"></i>Rapport système
                            </button>
                        </div>
                        <div class="col-md-3 col-6 mb-3">
                            <button class="btn btn-outline-primary w-100" onclick="refreshDashboard()">
                                <i class="fas fa-sync-alt me-2"></i>Actualiser
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Chart.js -->
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>

<script>
// Graphique de répartition par rôle
const roleCtx = document.getElementById('roleChart').getContext('2d');
const roleChart = new Chart(roleCtx, {
    type: 'doughnut',
    data: {
        labels: ['Admin', 'Modérateur', 'Utilisateur'],
        datasets: [{
            data: [
                <?php echo $adminStats['admin_users']; ?>,
                <?php echo $adminStats['moderator_users']; ?>,
                <?php echo $adminStats['regular_users']; ?>
            ],
            backgroundColor: [
                '#dc3545', // rouge pour admin
                '#ffc107', // jaune pour modérateur
                '#0d6efd'  // bleu pour utilisateur
            ],
            borderWidth: 1
        }]
    },
    options: {
        responsive: true,
        plugins: {
            legend: {
                position: 'bottom'
            }
        }
    }
});

// Graphique de répartition par méthode d'authentification
const authCtx = document.getElementById('authMethodChart').getContext('2d');
const authChart = new Chart(authCtx, {
    type: 'pie',
    data: {
        labels: ['Local', 'OAuth'],
        datasets: [{
            data: [
                <?php echo $adminStats['local_users']; ?>,
                <?php echo $adminStats['oauth_users']; ?>
            ],
            backgroundColor: [
                '#17a2b8', // cyan pour local
                '#198754'  // vert pour OAuth
            ],
            borderWidth: 1
        }]
    },
    options: {
        responsive: true,
        plugins: {
            legend: {
                position: 'bottom'
            }
        }
    }
});

// Fonctions d'action
function clearSystemCache() {
    if (confirm('Vider le cache système ? Cette action est irréversible.')) {
        fetch('actions.php?action=clear_cache')
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    alert('Cache vidé avec succès.');
                    refreshDashboard();
                } else {
                    alert('Erreur: ' + data.message);
                }
            })
            .catch(error => {
                alert('Erreur lors du vidage du cache.');
            });
    }
}

function backupDatabase() {
    if (confirm('Créer une sauvegarde de la base de données ?')) {
        const btn = event.target;
        btn.innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i>Sauvegarde...';
        btn.disabled = true;
        
        fetch('actions.php?action=backup_db')
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    alert('Sauvegarde créée avec succès: ' + data.filename);
                } else {
                    alert('Erreur: ' + data.message);
                }
                btn.innerHTML = '<i class="fas fa-database me-2"></i>Sauvegarde BD';
                btn.disabled = false;
            })
            .catch(error => {
                alert('Erreur lors de la sauvegarde.');
                btn.innerHTML = '<i class="fas fa-database me-2"></i>Sauvegarde BD';
                btn.disabled = false;
            });
    }
}

function sendSystemReport() {
    const email = prompt('Envoyer le rapport à quelle adresse email ?', '<?php echo $user['email']; ?>');
    if (email && email.includes('@')) {
        fetch('actions.php?action=system_report', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ email: email })
        })
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                alert('Rapport envoyé à ' + email);
            } else {
                alert('Erreur: ' + data.message);
            }
        })
        .catch(error => {
            alert('Erreur lors de l\'envoi du rapport.');
        });
    }
}

function refreshDashboard() {
    location.reload();
}

// Auto-refresh toutes les 5 minutes
setTimeout(() => {
    refreshDashboard();
}, 5 * 60 * 1000);

// Initialiser les tooltips
document.addEventListener('DOMContentLoaded', function() {
    const tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });
    
    // Ajouter un indicateur de temps
    const timeIndicator = document.createElement('div');
    timeIndicator.className = 'position-fixed bottom-0 end-0 m-3';
    timeIndicator.innerHTML = `
        <div class="card shadow-sm">
            <div class="card-body py-2">
                <small class="text-muted">
                    <i class="fas fa-clock me-1"></i>
                    <span id="currentTime">${new Date().toLocaleTimeString()}</span>
                </small>
            </div>
        </div>
    `;
    document.body.appendChild(timeIndicator);
    
    // Mettre à jour l'heure
    setInterval(() => {
        document.getElementById('currentTime').textContent = new Date().toLocaleTimeString();
    }, 1000);
});
</script>

<?php
// Inclure le pied de page
include '../includes/footer.php';
?>
