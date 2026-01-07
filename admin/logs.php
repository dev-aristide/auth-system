<?php
// admin/logs.php
require_once '../includes/config.php';
require_once '../includes/functions.php';

// Vérifier l'authentification et les permissions
requireLogin();

$user = getUser();
if (!$user || $user['role'] !== 'admin') {
    addFlash('error', 'Accès non autorisé.');
    redirect('../index.php');
}

// Types de logs disponibles
$logTypes = [
    'all' => ['icon' => 'fas fa-list', 'name' => 'Tous les logs', 'color' => 'secondary'],
    'auth' => ['icon' => 'fas fa-sign-in-alt', 'name' => 'Authentification', 'color' => 'primary'],
    'security' => ['icon' => 'fas fa-shield-alt', 'name' => 'Sécurité', 'color' => 'danger'],
    'admin' => ['icon' => 'fas fa-cog', 'name' => 'Administration', 'color' => 'warning'],
    'user' => ['icon' => 'fas fa-user', 'name' => 'Utilisateurs', 'color' => 'info'],
    'system' => ['icon' => 'fas fa-server', 'name' => 'Système', 'color' => 'dark'],
    'error' => ['icon' => 'fas fa-exclamation-circle', 'name' => 'Erreurs', 'color' => 'danger']
];

// Filtres
$typeFilter = sanitize($_GET['type'] ?? 'all');
$severityFilter = sanitize($_GET['severity'] ?? '');
$dateFilter = sanitize($_GET['date'] ?? '');
$searchFilter = sanitize($_GET['search'] ?? '');
$userIdFilter = intval($_GET['user_id'] ?? 0);
$ipFilter = sanitize($_GET['ip'] ?? '');

// Pagination
$currentPage = isset($_GET['page']) ? max(1, intval($_GET['page'])) : 1;
$perPage = 50;

// Construire la requête
$sql = "SELECT l.*, u.username, u.email 
        FROM logs l 
        LEFT JOIN users u ON l.user_id = u.id 
        WHERE 1=1";
$params = [];
$conditions = [];

// Filtre par type
if ($typeFilter !== 'all' && array_key_exists($typeFilter, $logTypes)) {
    $conditions[] = "l.type = ?";
    $params[] = $typeFilter;
}

// Filtre par sévérité
if ($severityFilter && in_array($severityFilter, ['info', 'warning', 'error', 'critical'])) {
    $conditions[] = "l.severity = ?";
    $params[] = $severityFilter;
}

// Filtre par date
if ($dateFilter) {
    $conditions[] = "DATE(l.created_at) = ?";
    $params[] = $dateFilter;
}

// Filtre par recherche
if ($searchFilter) {
    $conditions[] = "(l.message LIKE ? OR l.ip_address LIKE ? OR u.username LIKE ? OR u.email LIKE ?)";
    $searchTerm = "%$searchFilter%";
    $params = array_merge($params, [$searchTerm, $searchTerm, $searchTerm, $searchTerm]);
}

// Filtre par utilisateur
if ($userIdFilter > 0) {
    $conditions[] = "l.user_id = ?";
    $params[] = $userIdFilter;
}

// Filtre par IP
if ($ipFilter) {
    $conditions[] = "l.ip_address LIKE ?";
    $params[] = "%$ipFilter%";
}

// Appliquer les conditions
if (!empty($conditions)) {
    $sql .= " AND " . implode(" AND ", $conditions);
}

// Ordre de tri
$orderBy = sanitize($_GET['order'] ?? 'created_at');
$orderDir = sanitize($_GET['dir'] ?? 'desc');
$allowedOrders = ['id', 'created_at', 'type', 'severity', 'user_id', 'ip_address'];
$allowedDirs = ['asc', 'desc'];

if (!in_array($orderBy, $allowedOrders)) $orderBy = 'created_at';
if (!in_array($orderDir, $allowedDirs)) $orderDir = 'desc';

$sql .= " ORDER BY l.$orderBy $orderDir";

// Récupérer le nombre total
$countSql = "SELECT COUNT(*) FROM logs l LEFT JOIN users u ON l.user_id = u.id WHERE 1=1";
if (!empty($conditions)) {
    $countSql .= " AND " . implode(" AND ", $conditions);
}
$totalLogs = db()->fetchColumn($countSql, $params);
$totalPages = ceil($totalLogs / $perPage);

// Pagination
$offset = ($currentPage - 1) * $perPage;
$sql .= " LIMIT ? OFFSET ?";
$params[] = $perPage;
$params[] = $offset;

// Exécuter la requête
$logs = db()->fetchAll($sql, $params);

// Statistiques
$stats = [
    'total' => $totalLogs,
    'today' => db()->count('logs', 'DATE(created_at) = CURDATE()'),
    'yesterday' => db()->count('logs', 'DATE(created_at) = DATE_SUB(CURDATE(), INTERVAL 1 DAY)'),
    'errors' => db()->count('logs', "severity IN ('error', 'critical')"),
    'auth_logs' => db()->count('logs', "type = 'auth'"),
    'unique_ips' => db()->fetchColumn("SELECT COUNT(DISTINCT ip_address) FROM logs")
];

// Traitement des actions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrfToken = $_POST['csrf_token'] ?? '';
    $action = $_POST['action'] ?? '';
    
    if (!validateCsrfToken($csrfToken, 'admin_logs')) {
        addFlash('error', 'Erreur de sécurité. Veuillez réessayer.');
    } else {
        switch ($action) {
            case 'clear_logs':
                $days = intval($_POST['days'] ?? 0);
                $type = sanitize($_POST['clear_type'] ?? 'all');
                
                if ($days <= 0) {
                    addFlash('error', 'Nombre de jours invalide.');
                } else {
                    $where = "created_at < DATE_SUB(NOW(), INTERVAL ? DAY)";
                    $clearParams = [$days];
                    
                    if ($type !== 'all') {
                        $where .= " AND type = ?";
                        $clearParams[] = $type;
                    }
                    
                    $deleted = db()->execute("DELETE FROM logs WHERE $where", $clearParams);
                    
                    // Journaliser l'action
                    logAdminAction($user['id'], 'clear_logs', 
                        "Nettoyage de $deleted logs (plus vieux que $days jours, type: $type)");
                    
                    addFlash('success', "$deleted logs supprimés.");
                    
                    // Recharger la page
                    redirect('logs.php');
                }
                break;
                
            case 'export_logs':
                $format = sanitize($_POST['export_format'] ?? 'csv');
                $exportType = sanitize($_POST['export_type'] ?? 'all');
                
                // Construire la requête d'export
                $exportSql = "SELECT l.*, u.username, u.email 
                             FROM logs l 
                             LEFT JOIN users u ON l.user_id = u.id";
                
                $exportParams = [];
                $exportConditions = [];
                
                if ($exportType !== 'all') {
                    $exportConditions[] = "l.type = ?";
                    $exportParams[] = $exportType;
                }
                
                // Appliquer les mêmes filtres que l'affichage
                if (!empty($conditions)) {
                    $exportConditions = array_merge($exportConditions, $conditions);
                    $exportParams = array_merge($exportParams, $params);
                }
                
                if (!empty($exportConditions)) {
                    $exportSql .= " WHERE " . implode(" AND ", $exportConditions);
                }
                
                $exportSql .= " ORDER BY l.created_at DESC";
                
                $exportData = db()->fetchAll($exportSql, $exportParams);
                
                // Générer le fichier selon le format
                switch ($format) {
                    case 'csv':
                        header('Content-Type: text/csv; charset=utf-8');
                        header('Content-Disposition: attachment; filename="logs_' . date('Y-m-d') . '.csv"');
                        
                        $output = fopen('php://output', 'w');
                        fputcsv($output, ['ID', 'Date', 'Type', 'Sévérité', 'Utilisateur', 'IP', 'Message']);
                        
                        foreach ($exportData as $log) {
                            fputcsv($output, [
                                $log['id'],
                                $log['created_at'],
                                $log['type'],
                                $log['severity'],
                                $log['username'] ?: 'Anonyme',
                                $log['ip_address'],
                                $log['message']
                            ]);
                        }
                        
                        fclose($output);
                        exit;
                        break;
                        
                    case 'json':
                        header('Content-Type: application/json');
                        header('Content-Disposition: attachment; filename="logs_' . date('Y-m-d') . '.json"');
                        
                        echo json_encode($exportData, JSON_PRETTY_PRINT);
                        exit;
                        break;
                }
                break;
        }
    }
}

// Inclure l'en-tête HTML
$pageTitle = 'Consultation des logs';
include '../includes/header.php';
?>

<div class="container-fluid py-4">
    <!-- Titre et statistiques -->
    <div class="row mb-4">
        <div class="col-12">
            <div class="d-flex justify-content-between align-items-center">
                <h1 class="h3 mb-0">
                    <i class="fas fa-clipboard-list me-2"></i>Consultation des logs
                </h1>
                <div>
                    <button type="button" 
                            class="btn btn-warning" 
                            data-bs-toggle="modal" 
                            data-bs-target="#clearLogsModal">
                        <i class="fas fa-broom me-2"></i>Nettoyer les logs
                    </button>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Messages flash -->
    <?php echo displayFlashes(); ?>
    
    <!-- Statistiques -->
    <div class="row mb-4">
        <div class="col-md-2 col-sm-4 mb-3">
            <div class="card bg-primary text-white">
                <div class="card-body text-center">
                    <h2 class="display-6"><?php echo $stats['total']; ?></h2>
                    <p class="card-text mb-0">Total</p>
                </div>
            </div>
        </div>
        <div class="col-md-2 col-sm-4 mb-3">
            <div class="card bg-success text-white">
                <div class="card-body text-center">
                    <h2 class="display-6"><?php echo $stats['today']; ?></h2>
                    <p class="card-text mb-0">Aujourd'hui</p>
                </div>
            </div>
        </div>
        <div class="col-md-2 col-sm-4 mb-3">
            <div class="card bg-danger text-white">
                <div class="card-body text-center">
                    <h2 class="display-6"><?php echo $stats['errors']; ?></h2>
                    <p class="card-text mb-0">Erreurs</p>
                </div>
            </div>
        </div>
        <div class="col-md-2 col-sm-4 mb-3">
            <div class="card bg-info text-white">
                <div class="card-body text-center">
                    <h2 class="display-6"><?php echo $stats['auth_logs']; ?></h2>
                    <p class="card-text mb-0">Authentification</p>
                </div>
            </div>
        </div>
        <div class="col-md-2 col-sm-4 mb-3">
            <div class="card bg-warning text-white">
                <div class="card-body text-center">
                    <h2 class="display-6"><?php echo $stats['yesterday']; ?></h2>
                    <p class="card-text mb-0">Hier</p>
                </div>
            </div>
        </div>
        <div class="col-md-2 col-sm-4 mb-3">
            <div class="card bg-dark text-white">
                <div class="card-body text-center">
                    <h2 class="display-6"><?php echo $stats['unique_ips']; ?></h2>
                    <p class="card-text mb-0">IP uniques</p>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Filtres -->
    <div class="card shadow-sm mb-4">
        <div class="card-header bg-light">
            <h6 class="mb-0"><i class="fas fa-filter me-2"></i>Filtres</h6>
        </div>
        <div class="card-body">
            <form method="GET" action="" class="row g-3">
                <div class="col-md-2">
                    <label for="type" class="form-label">Type</label>
                    <select class="form-select" id="type" name="type">
                        <option value="all">Tous les types</option>
                        <?php foreach ($logTypes as $typeId => $typeInfo): ?>
                        <option value="<?php echo $typeId; ?>" 
                                <?php echo $typeFilter === $typeId ? 'selected' : ''; ?>>
                            <?php echo $typeInfo['name']; ?>
                        </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                
                <div class="col-md-2">
                    <label for="severity" class="form-label">Sévérité</label>
                    <select class="form-select" id="severity" name="severity">
                        <option value="">Toutes</option>
                        <option value="info" <?php echo $severityFilter === 'info' ? 'selected' : ''; ?>>Info</option>
                        <option value="warning" <?php echo $severityFilter === 'warning' ? 'selected' : ''; ?>>Warning</option>
                        <option value="error" <?php echo $severityFilter === 'error' ? 'selected' : ''; ?>>Error</option>
                        <option value="critical" <?php echo $severityFilter === 'critical' ? 'selected' : ''; ?>>Critical</option>
                    </select>
                </div>
                
                <div class="col-md-2">
                    <label for="date" class="form-label">Date</label>
                    <input type="date" 
                           class="form-control" 
                           id="date" 
                           name="date"
                           value="<?php echo htmlspecialchars($dateFilter); ?>">
                </div>
                
                <div class="col-md-3">
                    <label for="search" class="form-label">Recherche</label>
                    <input type="text" 
                           class="form-control" 
                           id="search" 
                           name="search"
                           value="<?php echo htmlspecialchars($searchFilter); ?>"
                           placeholder="Message, IP, utilisateur...">
                </div>
                
                <div class="col-md-2">
                    <label for="ip" class="form-label">IP</label>
                    <input type="text" 
                           class="form-control" 
                           id="ip" 
                           name="ip"
                           value="<?php echo htmlspecialchars($ipFilter); ?>"
                           placeholder="xxx.xxx.xxx.xxx">
                </div>
                
                <div class="col-md-1 d-flex align-items-end">
                    <button type="submit" class="btn btn-primary w-100">
                        <i class="fas fa-search"></i>
                    </button>
                </div>
            </form>
        </div>
    </div>
    
    <!-- Actions rapides -->
    <div class="card shadow-sm mb-4">
        <div class="card-header bg-light">
            <h6 class="mb-0"><i class="fas fa-bolt me-2"></i>Actions rapides</h6>
        </div>
        <div class="card-body">
            <div class="d-flex flex-wrap gap-2">
                <?php foreach ($logTypes as $typeId => $typeInfo): ?>
                <a href="?type=<?php echo $typeId; ?>" 
                   class="btn btn-outline-<?php echo $typeInfo['color']; ?>">
                    <i class="<?php echo $typeInfo['icon']; ?> me-2"></i>
                    <?php echo $typeInfo['name']; ?>
                </a>
                <?php endforeach; ?>
                
                <div class="dropdown ms-auto">
                    <button class="btn btn-outline-success dropdown-toggle" type="button" data-bs-toggle="dropdown">
                        <i class="fas fa-file-export me-2"></i>Exporter
                    </button>
                    <ul class="dropdown-menu">
                        <li>
                            <form method="POST" action="" class="px-2">
                                <?php echo csrfField('admin_logs'); ?>
                                <input type="hidden" name="action" value="export_logs">
                                <input type="hidden" name="export_format" value="csv">
                                <input type="hidden" name="export_type" value="<?php echo $typeFilter; ?>">
                                <button type="submit" class="dropdown-item">
                                    <i class="fas fa-file-csv me-2"></i>CSV (Excel)
                                </button>
                            </form>
                        </li>
                        <li>
                            <form method="POST" action="" class="px-2">
                                <?php echo csrfField('admin_logs'); ?>
                                <input type="hidden" name="action" value="export_logs">
                                <input type="hidden" name="export_format" value="json">
                                <input type="hidden" name="export_type" value="<?php echo $typeFilter; ?>">
                                <button type="submit" class="dropdown-item">
                                    <i class="fas fa-file-code me-2"></i>JSON
                                </button>
                            </form>
                        </li>
                    </ul>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Tableau des logs -->
    <div class="card shadow-sm">
        <div class="card-header bg-light d-flex justify-content-between align-items-center">
            <h6 class="mb-0">
                <i class="fas fa-list me-2"></i>
                Liste des logs (<?php echo $totalLogs; ?>)
                <?php if ($typeFilter !== 'all'): ?>
                    <span class="badge bg-<?php echo $logTypes[$typeFilter]['color']; ?> ms-2">
                        <?php echo $logTypes[$typeFilter]['name']; ?>
                    </span>
                <?php endif; ?>
            </h6>
            <div>
                <!-- Tri -->
                <div class="dropdown d-inline-block me-2">
                    <button class="btn btn-sm btn-outline-secondary dropdown-toggle" type="button" data-bs-toggle="dropdown">
                        <i class="fas fa-sort me-1"></i>Trier
                    </button>
                    <ul class="dropdown-menu">
                        <li><a class="dropdown-item" href="?order=created_at&dir=desc<?php echo $queryString; ?>">Date ↓</a></li>
                        <li><a class="dropdown-item" href="?order=created_at&dir=asc<?php echo $queryString; ?>">Date ↑</a></li>
                        <li><a class="dropdown-item" href="?order=severity&dir=desc<?php echo $queryString; ?>">Sévérité ↓</a></li>
                        <li><a class="dropdown-item" href="?order=type&dir=asc<?php echo $queryString; ?>">Type A-Z</a></li>
                    </ul>
                </div>
                
                <!-- Vue -->
                <div class="btn-group btn-group-sm" role="group">
                    <input type="radio" class="btn-check" name="viewMode" id="viewCompact" autocomplete="off" checked>
                    <label class="btn btn-outline-secondary" for="viewCompact" onclick="setViewMode('compact')">
                        <i class="fas fa-compress"></i>
                    </label>
                    
                    <input type="radio" class="btn-check" name="viewMode" id="viewDetailed" autocomplete="off">
                    <label class="btn btn-outline-secondary" for="viewDetailed" onclick="setViewMode('detailed')">
                        <i class="fas fa-expand"></i>
                    </label>
                </div>
            </div>
        </div>
        
        <div class="table-responsive">
            <table class="table table-hover mb-0" id="logsTable">
                <thead>
                    <tr>
                        <th width="80">ID</th>
                        <th width="150">Date/Heure</th>
                        <th width="100">Type</th>
                        <th width="100">Sévérité</th>
                        <th>Utilisateur</th>
                        <th width="120">IP</th>
                        <th>Message</th>
                        <th width="80">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($logs)): ?>
                        <tr>
                            <td colspan="8" class="text-center py-4">
                                <i class="fas fa-search fa-2x text-muted mb-3"></i>
                                <p class="text-muted">Aucun log trouvé.</p>
                            </td>
                        </tr>
                    <?php else: ?>
                        <?php foreach ($logs as $log): ?>
                        <tr class="log-row 
                            <?php echo $log['severity'] === 'error' ? 'table-danger' : 
                                   ($log['severity'] === 'warning' ? 'table-warning' : 
                                   ($log['severity'] === 'critical' ? 'bg-danger text-white' : '')); ?>">
                            <td><?php echo $log['id']; ?></td>
                            <td>
                                <div class="small">
                                    <?php echo formatDate($log['created_at'], 'd/m/Y'); ?>
                                    <div class="text-muted">
                                        <?php echo formatDate($log['created_at'], 'H:i:s'); ?>
                                    </div>
                                </div>
                            </td>
                            <td>
                                <span class="badge bg-<?php echo $logTypes[$log['type']]['color'] ?? 'secondary'; ?>">
                                    <i class="<?php echo $logTypes[$log['type']]['icon'] ?? 'fas fa-circle'; ?> me-1"></i>
                                    <?php echo ucfirst($log['type']); ?>
                                </span>
                            </td>
                            <td>
                                <?php 
                                $severityBadges = [
                                    'info' => 'primary',
                                    'warning' => 'warning',
                                    'error' => 'danger',
                                    'critical' => 'dark'
                                ];
                                ?>
                                <span class="badge bg-<?php echo $severityBadges[$log['severity']] ?? 'secondary'; ?>">
                                    <?php echo ucfirst($log['severity']); ?>
                                </span>
                            </td>
                            <td>
                                <?php if ($log['user_id']): ?>
                                    <div class="d-flex align-items-center">
                                        <div class="rounded-circle bg-primary d-flex align-items-center justify-content-center me-2" 
                                             style="width: 24px; height: 24px;">
                                            <span class="text-white small">
                                                <?php echo strtoupper(substr($log['username'] ?? '?', 0, 1)); ?>
                                            </span>
                                        </div>
                                        <div>
                                            <div><?php echo htmlspecialchars($log['username'] ?? 'Utilisateur'); ?></div>
                                            <div class="small text-muted">#<?php echo $log['user_id']; ?></div>
                                        </div>
                                    </div>
                                <?php else: ?>
                                    <span class="text-muted">Système</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <span class="font-monospace small"><?php echo htmlspecialchars($log['ip_address']); ?></span>
                                <?php if ($log['ip_address']): ?>
                                    <button type="button" 
                                            class="btn btn-sm btn-outline-secondary ms-1" 
                                            onclick="lookupIP('<?php echo $log['ip_address']; ?>')"
                                            title="Rechercher IP">
                                        <i class="fas fa-search"></i>
                                    </button>
                                <?php endif; ?>
                            </td>
                            <td>
                                <div class="log-message compact">
                                    <?php echo truncate(htmlspecialchars($log['message']), 100); ?>
                                </div>
                                <div class="log-message detailed" style="display: none;">
                                    <?php echo nl2br(htmlspecialchars($log['message'])); ?>
                                </div>
                            </td>
                            <td>
                                <div class="btn-group btn-group-sm" role="group">
                                    <button type="button" 
                                            class="btn btn-outline-info" 
                                            data-bs-toggle="modal" 
                                            data-bs-target="#logDetailModal<?php echo $log['id']; ?>"
                                            title="Détails">
                                        <i class="fas fa-eye"></i>
                                    </button>
                                    <button type="button" 
                                            class="btn btn-outline-secondary" 
                                            onclick="copyToClipboard('<?php echo addslashes($log['message']); ?>')"
                                            title="Copier">
                                        <i class="fas fa-copy"></i>
                                    </button>
                                </div>
                                
                                <!-- Modal Détails du log -->
                                <div class="modal fade" id="logDetailModal<?php echo $log['id']; ?>" tabindex="-1">
                                    <div class="modal-dialog modal-lg">
                                        <div class="modal-content">
                                            <div class="modal-header bg-<?php echo $severityBadges[$log['severity']] ?? 'secondary'; ?> text-white">
                                                <h5 class="modal-title">
                                                    <i class="fas fa-info-circle me-2"></i>
                                                    Détails du log #<?php echo $log['id']; ?>
                                                </h5>
                                                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                                            </div>
                                            <div class="modal-body">
                                                <table class="table table-sm">
                                                    <tr>
                                                        <th width="30%">ID:</th>
                                                        <td><?php echo $log['id']; ?></td>
                                                    </tr>
                                                    <tr>
                                                        <th>Date/Heure:</th>
                                                        <td><?php echo formatDate($log['created_at'], 'd/m/Y H:i:s'); ?></td>
                                                    </tr>
                                                    <tr>
                                                        <th>Type:</th>
                                                        <td>
                                                            <span class="badge bg-<?php echo $logTypes[$log['type']]['color'] ?? 'secondary'; ?>">
                                                                <?php echo ucfirst($log['type']); ?>
                                                            </span>
                                                        </td>
                                                    </tr>
                                                    <tr>
                                                        <th>Sévérité:</th>
                                                        <td>
                                                            <span class="badge bg-<?php echo $severityBadges[$log['severity']] ?? 'secondary'; ?>">
                                                                <?php echo ucfirst($log['severity']); ?>
                                                            </span>
                                                        </td>
                                                    </tr>
                                                    <tr>
                                                        <th>Utilisateur:</th>
                                                        <td>
                                                            <?php if ($log['user_id']): ?>
                                                                <div class="d-flex align-items-center">
                                                                    <div class="rounded-circle bg-primary d-flex align-items-center justify-content-center me-2" 
                                                                         style="width: 32px; height: 32px;">
                                                                        <span class="text-white">
                                                                            <?php echo strtoupper(substr($log['username'] ?? '?', 0, 1)); ?>
                                                                        </span>
                                                                    </div>
                                                                    <div>
                                                                        <div><?php echo htmlspecialchars($log['username']); ?></div>
                                                                        <div class="small text-muted">
                                                                            <?php echo htmlspecialchars($log['email']); ?>
                                                                        </div>
                                                                    </div>
                                                                </div>
                                                            <?php else: ?>
                                                                <span class="text-muted">Système</span>
                                                            <?php endif; ?>
                                                        </td>
                                                    </tr>
                                                    <tr>
                                                        <th>Adresse IP:</th>
                                                        <td>
                                                            <span class="font-monospace"><?php echo htmlspecialchars($log['ip_address']); ?></span>
                                                            <button type="button" 
                                                                    class="btn btn-sm btn-outline-primary ms-2"
                                                                    onclick="lookupIP('<?php echo $log['ip_address']; ?>')">
                                                                <i class="fas fa-search me-1"></i>Rechercher
                                                            </button>
                                                        </td>
                                                    </tr>
                                                    <tr>
                                                        <th>Agent utilisateur:</th>
                                                        <td>
                                                            <code class="small"><?php echo htmlspecialchars($log['user_agent'] ?? 'Non spécifié'); ?></code>
                                                        </td>
                                                    </tr>
                                                    <tr>
                                                        <th>URL:</th>
                                                        <td>
                                                            <code class="small"><?php echo htmlspecialchars($log['url'] ?? 'Non spécifié'); ?></code>
                                                        </td>
                                                    </tr>
                                                    <tr>
                                                        <th>Données supplémentaires:</th>
                                                        <td>
                                                            <?php if ($log['extra_data']): ?>
                                                                <pre class="bg-light p-2 small"><?php echo htmlspecialchars($log['extra_data']); ?></pre>
                                                            <?php else: ?>
                                                                <span class="text-muted">Aucune</span>
                                                            <?php endif; ?>
                                                        </td>
                                                    </tr>
                                                    <tr>
                                                        <th>Message:</th>
                                                        <td>
                                                            <div class="alert alert-<?php echo $severityBadges[$log['severity']] ?? 'secondary'; ?>">
                                                                <?php echo nl2br(htmlspecialchars($log['message'])); ?>
                                                            </div>
                                                        </td>
                                                    </tr>
                                                </table>
                                            </div>
                                            <div class="modal-footer">
                                                <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Fermer</button>
                                                <button type="button" 
                                                        class="btn btn-primary"
                                                        onclick="copyToClipboard('<?php echo addslashes(json_encode($log, JSON_PRETTY_PRINT)); ?>')">
                                                    <i class="fas fa-copy me-2"></i>Copier tout
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
        
        <!-- Pagination -->
        <?php if ($totalPages > 1): ?>
        <div class="card-footer">
            <nav aria-label="Pagination">
                <ul class="pagination justify-content-center mb-0">
                    <!-- Page précédente -->
                    <li class="page-item <?php echo $currentPage == 1 ? 'disabled' : ''; ?>">
                        <a class="page-link" 
                           href="?page=<?php echo $currentPage - 1; ?><?php echo $queryString; ?>">
                            <i class="fas fa-chevron-left"></i>
                        </a>
                    </li>
                    
                    <!-- Pages -->
                    <?php
                    $startPage = max(1, $currentPage - 2);
                    $endPage = min($totalPages, $currentPage + 2);
                    
                    if ($startPage > 1) {
                        echo '<li class="page-item"><a class="page-link" href="?page=1' . $queryString . '">1</a></li>';
                        if ($startPage > 2) {
                            echo '<li class="page-item disabled"><span class="page-link">...</span></li>';
                        }
                    }
                    
                    for ($i = $startPage; $i <= $endPage; $i++) {
                        $active = $i == $currentPage ? 'active' : '';
                        echo '<li class="page-item ' . $active . '">';
                        echo '<a class="page-link" href="?page=' . $i . $queryString . '">' . $i . '</a>';
                        echo '</li>';
                    }
                    
                    if ($endPage < $totalPages) {
                        if ($endPage < $totalPages - 1) {
                            echo '<li class="page-item disabled"><span class="page-link">...</span></li>';
                        }
                        echo '<li class="page-item"><a class="page-link" href="?page=' . $totalPages . $queryString . '">' . $totalPages . '</a></li>';
                    }
                    ?>
                    
                    <!-- Page suivante -->
                    <li class="page-item <?php echo $currentPage == $totalPages ? 'disabled' : ''; ?>">
                        <a class="page-link" 
                           href="?page=<?php echo $currentPage + 1; ?><?php echo $queryString; ?>">
                            <i class="fas fa-chevron-right"></i>
                        </a>
                    </li>
                </ul>
            </nav>
        </div>
        <?php endif; ?>
    </div>
</div>

<!-- Modal Nettoyer les logs -->
<div class="modal fade" id="clearLogsModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <form method="POST" action="">
                <?php echo csrfField('admin_logs'); ?>
                <input type="hidden" name="action" value="clear_logs">
                
                <div class="modal-header bg-warning text-dark">
                    <h5 class="modal-title">
                        <i class="fas fa-broom me-2"></i>Nettoyer les logs
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <div class="alert alert-warning">
                        <i class="fas fa-exclamation-triangle me-2"></i>
                        <strong>Attention :</strong> Cette action est irréversible.
                    </div>
                    
                    <div class="mb-3">
                        <label for="days" class="form-label">Supprimer les logs plus vieux que :</label>
                        <select class="form-select" id="days" name="days" required>
                            <option value="7">7 jours</option>
                            <option value="30" selected>30 jours</option>
                            <option value="60">60 jours</option>
                            <option value="90">90 jours</option>
                            <option value="180">180 jours</option>
                            <option value="365">1 an</option>
                        </select>
                        <div class="form-text">
                            Les logs plus récents seront conservés.
                        </div>
                    </div>
                    
                    <div class="mb-3">
                        <label for="clear_type" class="form-label">Type de logs :</label>
                        <select class="form-select" id="clear_type" name="clear_type">
                            <option value="all">Tous les types</option>
                            <?php foreach ($logTypes as $typeId => $typeInfo): ?>
                                <?php if ($typeId !== 'all'): ?>
                                <option value="<?php echo $typeId; ?>">
                                    <?php echo $typeInfo['name']; ?>
                                </option>
                                <?php endif; ?>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    
                    <div class="alert alert-info">
                        <i class="fas fa-info-circle me-2"></i>
                        Cette action n'affectera pas les logs de sécurité critique.
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-warning">
                        <i class="fas fa-broom me-2"></i>Nettoyer
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
// Vue compacte/détaillée
function setViewMode(mode) {
    const rows = document.querySelectorAll('.log-row');
    
    rows.forEach(row => {
        const compactMessage = row.querySelector('.log-message.compact');
        const detailedMessage = row.querySelector('.log-message.detailed');
        
        if (mode === 'compact') {
            compactMessage.style.display = '';
            detailedMessage.style.display = 'none';
        } else {
            compactMessage.style.display = 'none';
            detailedMessage.style.display = '';
        }
    });
    
    // Sauvegarder la préférence
    localStorage.setItem('logsViewMode', mode);
}

// Restaurer la vue
document.addEventListener('DOMContentLoaded', function() {
    const savedMode = localStorage.getItem('logsViewMode') || 'compact';
    setViewMode(savedMode);
    
    // Cocher le bon bouton
    if (savedMode === 'compact') {
        document.getElementById('viewCompact').checked = true;
    } else {
        document.getElementById('viewDetailed').checked = true;
    }
});

// Recherche d'IP
function lookupIP(ip) {
    window.open(`https://whatismyipaddress.com/ip/${ip}`, '_blank');
}

// Copier dans le presse-papier
function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(function() {
        // Afficher une notification
        const toast = document.createElement('div');
        toast.className = 'position-fixed bottom-0 end-0 p-3';
        toast.style.zIndex = '1050';
        toast.innerHTML = `
            <div class="toast show" role="alert">
                <div class="toast-header bg-success text-white">
                    <strong class="me-auto">Copié !</strong>
                    <button type="button" class="btn-close btn-close-white" data-bs-dismiss="toast"></button>
                </div>
                <div class="toast-body">
                    Contenu copié dans le presse-papier.
                </div>
            </div>
        `;
        document.body.appendChild(toast);
        
        setTimeout(function() {
            toast.remove();
        }, 3000);
    }).catch(function(err) {
        alert('Erreur lors de la copie : ' + err);
    });
}

// Auto-refresh (toutes les 30 secondes)
let refreshInterval;
const autoRefresh = localStorage.getItem('logsAutoRefresh') === 'true';

if (autoRefresh) {
    refreshInterval = setInterval(function() {
        window.location.reload();
    }, 30000);
}

// Toggle auto-refresh
function toggleAutoRefresh() {
    const newState = !autoRefresh;
    localStorage.setItem('logsAutoRefresh', newState);
    
    if (newState) {
        refreshInterval = setInterval(function() {
            window.location.reload();
        }, 30000);
        alert('Auto-refresh activé (30 secondes)');
    } else {
        clearInterval(refreshInterval);
        alert('Auto-refresh désactivé');
    }
}

// Recherche en temps réel
const searchInput = document.getElementById('search');
if (searchInput) {
    let searchTimer;
    
    searchInput.addEventListener('input', function() {
        clearTimeout(searchTimer);
        searchTimer = setTimeout(function() {
            // Soumettre le formulaire
            searchInput.closest('form').submit();
        }, 500);
    });
}

// Tri par colonne
document.addEventListener('DOMContentLoaded', function() {
    const headers = document.querySelectorAll('th[data-sortable]');
    
    headers.forEach(header => {
        header.style.cursor = 'pointer';
        header.addEventListener('click', function() {
            const orderBy = this.dataset.column;
            const currentDir = this.dataset.direction || 'desc';
            const newDir = currentDir === 'desc' ? 'asc' : 'desc';
            
            // Mettre à jour l'URL
            const url = new URL(window.location);
            url.searchParams.set('order', orderBy);
            url.searchParams.set('dir', newDir);
            window.location.href = url.toString();
        });
    });
});
</script>

<?php
// Inclure le pied de page
include '../includes/footer.php';
?>
