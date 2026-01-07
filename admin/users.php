<?php
// admin/users.php
require_once '../includes/config.php';
require_once '../includes/functions.php';

// Vérifier l'authentification et les permissions
requireLogin();

$user = getUser();
if (!$user || $user['role'] !== 'admin') {
    addFlash('error', 'Accès non autorisé.');
    redirect('../index.php');
}

// Initialisation
$errors = [];
$success = false;
$action = $_GET['action'] ?? 'list';
$userId = $_GET['id'] ?? 0;
$currentPage = isset($_GET['page']) ? max(1, intval($_GET['page'])) : 1;
$perPage = 20;

// Traitement des actions POST
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrfToken = $_POST['csrf_token'] ?? '';
    $postAction = $_POST['action'] ?? '';
    $userId = intval($_POST['user_id'] ?? 0);
    
    if (!validateCsrfToken($csrfToken, 'admin_users')) {
        $errors[] = 'Erreur de sécurité. Veuillez réessayer.';
    } elseif ($userId === $user['id']) {
        $errors[] = 'Vous ne pouvez pas modifier votre propre compte depuis cette interface.';
    } else {
        switch ($postAction) {
            case 'update_role':
                $newRole = sanitize($_POST['role'] ?? '');
                $allowedRoles = ['user', 'moderator', 'admin'];
                
                if (in_array($newRole, $allowedRoles)) {
                    try {
                        db()->execute(
                            "UPDATE users SET role = ?, updated_at = NOW() WHERE id = ?",
                            [$newRole, $userId]
                        );
                        
                        // Journaliser l'action
                        logAdminAction($user['id'], 'update_role', 
                            "Changement de rôle pour l'utilisateur #$userId : $newRole");
                        
                        $success = true;
                        addFlash('success', 'Rôle mis à jour avec succès.');
                    } catch (Exception $e) {
                        error_log("Update role error: " . $e->getMessage());
                        $errors[] = 'Erreur lors de la mise à jour du rôle.';
                    }
                } else {
                    $errors[] = 'Rôle invalide.';
                }
                break;
                
            case 'toggle_active':
                try {
                    $currentStatus = db()->fetchColumn(
                        "SELECT is_active FROM users WHERE id = ?",
                        [$userId]
                    );
                    
                    $newStatus = $currentStatus ? 0 : 1;
                    
                    db()->execute(
                        "UPDATE users SET is_active = ?, updated_at = NOW() WHERE id = ?",
                        [$newStatus, $userId]
                    );
                    
                    $statusText = $newStatus ? 'activé' : 'désactivé';
                    
                    // Journaliser l'action
                    logAdminAction($user['id'], 'toggle_active', 
                        "Changement de statut pour l'utilisateur #$userId : $statusText");
                    
                    $success = true;
                    addFlash('success', "Compte $statusText avec succès.");
                } catch (Exception $e) {
                    error_log("Toggle active error: " . $e->getMessage());
                    $errors[] = 'Erreur lors de la modification du statut.';
                }
                break;
                
            case 'toggle_verified':
                try {
                    $currentStatus = db()->fetchColumn(
                        "SELECT email_verified FROM users WHERE id = ?",
                        [$userId]
                    );
                    
                    $newStatus = $currentStatus ? 0 : 1;
                    
                    db()->execute(
                        "UPDATE users SET email_verified = ?, updated_at = NOW() WHERE id = ?",
                        [$newStatus, $userId]
                    );
                    
                    $statusText = $newStatus ? 'vérifié' : 'non vérifié';
                    
                    // Journaliser l'action
                    logAdminAction($user['id'], 'toggle_verified', 
                        "Changement vérification email pour l'utilisateur #$userId : $statusText");
                    
                    $success = true;
                    addFlash('success', "Email $statusText avec succès.");
                } catch (Exception $e) {
                    error_log("Toggle verified error: " . $e->getMessage());
                    $errors[] = 'Erreur lors de la modification de la vérification.';
                }
                break;
                
            case 'reset_password':
                $newPassword = generateToken(12); // Mot de passe temporaire
                $passwordHash = hashPassword($newPassword);
                
                try {
                    db()->execute(
                        "UPDATE users SET password_hash = ?, reset_token = NULL, updated_at = NOW() WHERE id = ?",
                        [$passwordHash, $userId]
                    );
                    
                    // Récupérer l'email de l'utilisateur
                    $userEmail = db()->fetchColumn(
                        "SELECT email FROM users WHERE id = ?",
                        [$userId]
                    );
                    
                    // Envoyer le nouveau mot de passe par email
                    $emailBody = "
                        <h3>Réinitialisation de votre mot de passe</h3>
                        <p>Votre mot de passe a été réinitialisé par un administrateur.</p>
                        <p>Votre nouveau mot de passe temporaire est : <strong>$newPassword</strong></p>
                        <p>Veuillez changer ce mot de passe immédiatement après votre prochaine connexion.</p>
                        <p><em>Pour des raisons de sécurité, ce mot de passe a été généré automatiquement.</em></p>
                    ";
                    
                    sendEmail($userEmail, 'Réinitialisation de votre mot de passe', $emailBody);
                    
                    // Journaliser l'action
                    logAdminAction($user['id'], 'reset_password', 
                        "Réinitialisation du mot de passe pour l'utilisateur #$userId");
                    
                    $success = true;
                    addFlash('success', 'Mot de passe réinitialisé et envoyé par email.');
                } catch (Exception $e) {
                    error_log("Reset password error: " . $e->getMessage());
                    $errors[] = 'Erreur lors de la réinitialisation du mot de passe.';
                }
                break;
                
            case 'delete_user':
                $confirm = sanitize($_POST['confirm'] ?? '');
                
                if ($confirm === 'SUPPRIMER') {
                    try {
                        // Soft delete : marquer comme supprimé
                        db()->execute(
                            "UPDATE users SET 
                             is_active = FALSE,
                             deleted_at = NOW(),
                             email = CONCAT(email, '_deleted_', ?),
                             username = CONCAT(username, '_deleted_', ?),
                             updated_at = NOW()
                             WHERE id = ?",
                            [time(), time(), $userId]
                        );
                        
                        // Supprimer toutes les sessions
                        db()->execute(
                            "DELETE FROM user_sessions WHERE user_id = ?",
                            [$userId]
                        );
                        
                        // Journaliser l'action
                        logAdminAction($user['id'], 'delete_user', 
                            "Suppression de l'utilisateur #$userId");
                        
                        $success = true;
                        addFlash('success', 'Utilisateur supprimé avec succès.');
                    } catch (Exception $e) {
                        error_log("Delete user error: " . $e->getMessage());
                        $errors[] = 'Erreur lors de la suppression de l\'utilisateur.';
                    }
                } else {
                    $errors[] = 'Vous devez taper "SUPPRIMER" pour confirmer la suppression.';
                }
                break;
                
            case 'bulk_action':
                $bulkAction = $_POST['bulk_action'] ?? '';
                $selectedUsers = $_POST['selected_users'] ?? [];
                
                if (empty($selectedUsers)) {
                    $errors[] = 'Aucun utilisateur sélectionné.';
                } else {
                    $userIds = array_map('intval', $selectedUsers);
                    $placeholders = str_repeat('?,', count($userIds) - 1) . '?';
                    
                    switch ($bulkAction) {
                        case 'activate':
                            db()->execute(
                                "UPDATE users SET is_active = 1, updated_at = NOW() WHERE id IN ($placeholders)",
                                $userIds
                            );
                            $actionText = 'activés';
                            break;
                            
                        case 'deactivate':
                            db()->execute(
                                "UPDATE users SET is_active = 0, updated_at = NOW() WHERE id IN ($placeholders)",
                                $userIds
                            );
                            $actionText = 'désactivés';
                            break;
                            
                        case 'verify':
                            db()->execute(
                                "UPDATE users SET email_verified = 1, updated_at = NOW() WHERE id IN ($placeholders)",
                                $userIds
                            );
                            $actionText = 'vérifiés';
                            break;
                            
                        case 'unverify':
                            db()->execute(
                                "UPDATE users SET email_verified = 0, updated_at = NOW() WHERE id IN ($placeholders)",
                                $userIds
                            );
                            $actionText = 'non vérifiés';
                            break;
                            
                        case 'make_admin':
                            db()->execute(
                                "UPDATE users SET role = 'admin', updated_at = NOW() WHERE id IN ($placeholders)",
                                $userIds
                            );
                            $actionText = 'promus administrateurs';
                            break;
                            
                        case 'make_user':
                            db()->execute(
                                "UPDATE users SET role = 'user', updated_at = NOW() WHERE id IN ($placeholders)",
                                $userIds
                            );
                            $actionText = 'rétrogradés utilisateurs';
                            break;
                            
                        default:
                            $errors[] = 'Action groupée invalide.';
                            break;
                    }
                    
                    if (empty($errors)) {
                        // Journaliser l'action
                        logAdminAction($user['id'], 'bulk_action', 
                            "Action groupée : $bulkAction sur " . count($userIds) . " utilisateurs");
                        
                        $success = true;
                        addFlash('success', count($userIds) . " utilisateurs $actionText avec succès.");
                    }
                }
                break;
        }
    }
    
    // Rediriger pour éviter la resoumission du formulaire
    if ($success) {
        redirect('users.php');
    }
}

// Fonction pour journaliser les actions administrateur
function logAdminAction($adminId, $action, $description) {
    $ip = $_SERVER['REMOTE_ADDR'];
    $userAgent = $_SERVER['HTTP_USER_AGENT'];
    
    db()->execute(
        "INSERT INTO admin_logs (admin_id, action, description, ip_address, user_agent) 
         VALUES (?, ?, ?, ?, ?)",
        [$adminId, $action, $description, $ip, $userAgent]
    );
}

// Récupérer les statistiques
$stats = [
    'total_users' => db()->count('users', 'deleted_at IS NULL'),
    'active_users' => db()->count('users', 'is_active = TRUE AND deleted_at IS NULL'),
    'verified_users' => db()->count('users', 'email_verified = TRUE AND deleted_at IS NULL'),
    'admins' => db()->count('users', "role = 'admin' AND deleted_at IS NULL"),
    'today_registrations' => db()->count('users', 'DATE(created_at) = CURDATE() AND deleted_at IS NULL'),
    'yesterday_registrations' => db()->count('users', 'DATE(created_at) = DATE_SUB(CURDATE(), INTERVAL 1 DAY) AND deleted_at IS NULL')
];

// Recherche et filtres
$search = sanitize($_GET['search'] ?? '');
$roleFilter = sanitize($_GET['role'] ?? '');
$statusFilter = sanitize($_GET['status'] ?? '');
$verifiedFilter = sanitize($_GET['verified'] ?? '');
$providerFilter = sanitize($_GET['provider'] ?? '');

// Construire la requête de base
$sql = "SELECT * FROM users WHERE deleted_at IS NULL";
$params = [];
$conditions = [];

if ($search) {
    $conditions[] = "(username LIKE ? OR email LIKE ? OR first_name LIKE ? OR last_name LIKE ?)";
    $searchTerm = "%$search%";
    $params = array_merge($params, [$searchTerm, $searchTerm, $searchTerm, $searchTerm]);
}

if ($roleFilter && in_array($roleFilter, ['user', 'moderator', 'admin'])) {
    $conditions[] = "role = ?";
    $params[] = $roleFilter;
}

if ($statusFilter === 'active') {
    $conditions[] = "is_active = TRUE";
} elseif ($statusFilter === 'inactive') {
    $conditions[] = "is_active = FALSE";
}

if ($verifiedFilter === 'verified') {
    $conditions[] = "email_verified = TRUE";
} elseif ($verifiedFilter === 'unverified') {
    $conditions[] = "email_verified = FALSE";
}

if ($providerFilter && in_array($providerFilter, ['local', 'google', 'facebook', 'microsoft'])) {
    $conditions[] = "provider = ?";
    $params[] = $providerFilter;
}

if (!empty($conditions)) {
    $sql .= " AND " . implode(" AND ", $conditions);
}

// Ordre de tri
$orderBy = sanitize($_GET['order'] ?? 'created_at');
$orderDir = sanitize($_GET['dir'] ?? 'desc');
$allowedOrders = ['id', 'username', 'email', 'created_at', 'last_login', 'role'];
$allowedDirs = ['asc', 'desc'];

if (!in_array($orderBy, $allowedOrders)) $orderBy = 'created_at';
if (!in_array($orderDir, $allowedDirs)) $orderDir = 'desc';

$sql .= " ORDER BY $orderBy $orderDir";

// Pagination
$totalUsers = db()->count($sql, $params);
$totalPages = ceil($totalUsers / $perPage);
$offset = ($currentPage - 1) * $perPage;

$sql .= " LIMIT ? OFFSET ?";
$params[] = $perPage;
$params[] = $offset;

$users = db()->fetchAll($sql, $params);

// Inclure l'en-tête HTML
$pageTitle = 'Gestion des utilisateurs';
include '../includes/header.php';
?>

<div class="container-fluid py-4">
    <!-- Titre et statistiques -->
    <div class="row mb-4">
        <div class="col-12">
            <div class="d-flex justify-content-between align-items-center">
                <h1 class="h3 mb-0">
                    <i class="fas fa-users me-2"></i>Gestion des utilisateurs
                </h1>
                <div>
                    <a href="users.php?action=add" class="btn btn-primary">
                        <i class="fas fa-user-plus me-2"></i>Ajouter un utilisateur
                    </a>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Messages flash -->
    <?php echo displayFlashes(); ?>
    
    <?php if (!empty($errors)): ?>
        <div class="alert alert-danger">
            <ul class="mb-0">
                <?php foreach ($errors as $error): ?>
                    <li><?php echo htmlspecialchars($error); ?></li>
                <?php endforeach; ?>
            </ul>
        </div>
    <?php endif; ?>
    
    <!-- Statistiques -->
    <div class="row mb-4">
        <div class="col-md-2 col-sm-4 mb-3">
            <div class="card bg-primary text-white">
                <div class="card-body text-center">
                    <h2 class="display-6"><?php echo $stats['total_users']; ?></h2>
                    <p class="card-text mb-0">Utilisateurs</p>
                </div>
            </div>
        </div>
        <div class="col-md-2 col-sm-4 mb-3">
            <div class="card bg-success text-white">
                <div class="card-body text-center">
                    <h2 class="display-6"><?php echo $stats['active_users']; ?></h2>
                    <p class="card-text mb-0">Actifs</p>
                </div>
            </div>
        </div>
        <div class="col-md-2 col-sm-4 mb-3">
            <div class="card bg-info text-white">
                <div class="card-body text-center">
                    <h2 class="display-6"><?php echo $stats['verified_users']; ?></h2>
                    <p class="card-text mb-0">Vérifiés</p>
                </div>
            </div>
        </div>
        <div class="col-md-2 col-sm-4 mb-3">
            <div class="card bg-warning text-white">
                <div class="card-body text-center">
                    <h2 class="display-6"><?php echo $stats['admins']; ?></h2>
                    <p class="card-text mb-0">Administrateurs</p>
                </div>
            </div>
        </div>
        <div class="col-md-2 col-sm-4 mb-3">
            <div class="card bg-secondary text-white">
                <div class="card-body text-center">
                    <h2 class="display-6"><?php echo $stats['today_registrations']; ?></h2>
                    <p class="card-text mb-0">Aujourd'hui</p>
                </div>
            </div>
        </div>
        <div class="col-md-2 col-sm-4 mb-3">
            <div class="card bg-dark text-white">
                <div class="card-body text-center">
                    <h2 class="display-6"><?php echo $stats['yesterday_registrations']; ?></h2>
                    <p class="card-text mb-0">Hier</p>
                </div>
            </div>
        </div>
    </div>
    
    <!-- Formulaire de recherche et filtres -->
    <div class="card shadow-sm mb-4">
        <div class="card-header bg-light">
            <h6 class="mb-0"><i class="fas fa-filter me-2"></i>Filtres et recherche</h6>
        </div>
        <div class="card-body">
            <form method="GET" action="" class="row g-3">
                <div class="col-md-3">
                    <label for="search" class="form-label">Recherche</label>
                    <input type="text" 
                           class="form-control" 
                           id="search" 
                           name="search" 
                           value="<?php echo htmlspecialchars($search); ?>"
                           placeholder="Nom, email...">
                </div>
                
                <div class="col-md-2">
                    <label for="role" class="form-label">Rôle</label>
                    <select class="form-select" id="role" name="role">
                        <option value="">Tous les rôles</option>
                        <option value="user" <?php echo $roleFilter === 'user' ? 'selected' : ''; ?>>Utilisateur</option>
                        <option value="moderator" <?php echo $roleFilter === 'moderator' ? 'selected' : ''; ?>>Modérateur</option>
                        <option value="admin" <?php echo $roleFilter === 'admin' ? 'selected' : ''; ?>>Administrateur</option>
                    </select>
                </div>
                
                <div class="col-md-2">
                    <label for="status" class="form-label">Statut</label>
                    <select class="form-select" id="status" name="status">
                        <option value="">Tous les statuts</option>
                        <option value="active" <?php echo $statusFilter === 'active' ? 'selected' : ''; ?>>Actif</option>
                        <option value="inactive" <?php echo $statusFilter === 'inactive' ? 'selected' : ''; ?>>Inactif</option>
                    </select>
                </div>
                
                <div class="col-md-2">
                    <label for="verified" class="form-label">Email vérifié</label>
                    <select class="form-select" id="verified" name="verified">
                        <option value="">Tous</option>
                        <option value="verified" <?php echo $verifiedFilter === 'verified' ? 'selected' : ''; ?>>Vérifié</option>
                        <option value="unverified" <?php echo $verifiedFilter === 'unverified' ? 'selected' : ''; ?>>Non vérifié</option>
                    </select>
                </div>
                
                <div class="col-md-2">
                    <label for="provider" class="form-label">Fournisseur</label>
                    <select class="form-select" id="provider" name="provider">
                        <option value="">Tous</option>
                        <option value="local" <?php echo $providerFilter === 'local' ? 'selected' : ''; ?>>Local</option>
                        <option value="google" <?php echo $providerFilter === 'google' ? 'selected' : ''; ?>>Google</option>
                        <option value="facebook" <?php echo $providerFilter === 'facebook' ? 'selected' : ''; ?>>Facebook</option>
                        <option value="microsoft" <?php echo $providerFilter === 'microsoft' ? 'selected' : ''; ?>>Microsoft</option>
                    </select>
                </div>
                
                <div class="col-md-1 d-flex align-items-end">
                    <button type="submit" class="btn btn-primary w-100">
                        <i class="fas fa-search"></i>
                    </button>
                </div>
            </form>
        </div>
    </div>
    
    <!-- Actions groupées -->
    <form method="POST" action="" id="bulkForm">
        <?php echo csrfField('admin_users'); ?>
        <input type="hidden" name="action" value="bulk_action">
        
        <div class="card shadow-sm mb-4">
            <div class="card-header bg-light d-flex justify-content-between align-items-center">
                <h6 class="mb-0"><i class="fas fa-cog me-2"></i>Actions groupées</h6>
                <div>
                    <span id="selectedCount" class="badge bg-primary">0 sélectionnés</span>
                </div>
            </div>
            <div class="card-body">
                <div class="row align-items-center">
                    <div class="col-md-4 mb-3 mb-md-0">
                        <select class="form-select" name="bulk_action" id="bulkAction" required>
                            <option value="">Sélectionner une action...</option>
                            <option value="activate">Activer les comptes</option>
                            <option value="deactivate">Désactiver les comptes</option>
                            <option value="verify">Marquer comme vérifié</option>
                            <option value="unverify">Marquer comme non vérifié</option>
                            <option value="make_admin">Promouvoir administrateur</option>
                            <option value="make_user">Rétrograder utilisateur</option>
                        </select>
                    </div>
                    <div class="col-md-4">
                        <button type="submit" class="btn btn-primary" id="bulkSubmit" disabled>
                            <i class="fas fa-play me-2"></i>Appliquer aux sélectionnés
                        </button>
                        <button type="button" class="btn btn-outline-secondary" id="selectAll">
                            <i class="fas fa-check-square me-2"></i>Tout sélectionner
                        </button>
                    </div>
                    <div class="col-md-4 text-md-end">
                        <a href="users.php" class="btn btn-outline-secondary">
                            <i class="fas fa-redo me-2"></i>Réinitialiser les filtres
                        </a>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Tableau des utilisateurs -->
        <div class="card shadow-sm">
            <div class="card-header bg-light d-flex justify-content-between align-items-center">
                <h6 class="mb-0">
                    <i class="fas fa-list me-2"></i>
                    Liste des utilisateurs (<?php echo $totalUsers; ?>)
                </h6>
                <div class="d-flex gap-2">
                    <!-- Tri -->
                    <div class="dropdown">
                        <button class="btn btn-sm btn-outline-secondary dropdown-toggle" type="button" data-bs-toggle="dropdown">
                            <i class="fas fa-sort me-1"></i>Trier
                        </button>
                        <ul class="dropdown-menu">
                            <li><a class="dropdown-item" href="?order=created_at&dir=desc<?php echo $queryString; ?>">Date d'inscription ↓</a></li>
                            <li><a class="dropdown-item" href="?order=created_at&dir=asc<?php echo $queryString; ?>">Date d'inscription ↑</a></li>
                            <li><a class="dropdown-item" href="?order=username&dir=asc<?php echo $queryString; ?>">Nom d'utilisateur A-Z</a></li>
                            <li><a class="dropdown-item" href="?order=username&dir=desc<?php echo $queryString; ?>">Nom d'utilisateur Z-A</a></li>
                            <li><a class="dropdown-item" href="?order=last_login&dir=desc<?php echo $queryString; ?>">Dernière connexion ↓</a></li>
                            <li><a class="dropdown-item" href="?order=role&dir=asc<?php echo $queryString; ?>">Rôle A-Z</a></li>
                        </ul>
                    </div>
                    
                    <!-- Export -->
                    <button type="button" class="btn btn-sm btn-outline-success" data-bs-toggle="modal" data-bs-target="#exportModal">
                        <i class="fas fa-file-export me-1"></i>Exporter
                    </button>
                </div>
            </div>
            
            <div class="table-responsive">
                <table class="table table-hover mb-0">
                    <thead>
                        <tr>
                            <th width="50">
                                <input type="checkbox" id="selectAllCheckbox">
                            </th>
                            <th>ID</th>
                            <th>Utilisateur</th>
                            <th>Email</th>
                            <th>Rôle</th>
                            <th>Statut</th>
                            <th>Inscription</th>
                            <th>Dernière connexion</th>
                            <th>Fournisseur</th>
                            <th width="150">Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if (empty($users)): ?>
                            <tr>
                                <td colspan="10" class="text-center py-4">
                                    <i class="fas fa-users-slash fa-2x text-muted mb-3"></i>
                                    <p class="text-muted">Aucun utilisateur trouvé.</p>
                                </td>
                            </tr>
                        <?php else: ?>
                            <?php foreach ($users as $u): ?>
                            <tr>
                                <td>
                                    <input type="checkbox" class="user-checkbox" name="selected_users[]" value="<?php echo $u['id']; ?>">
                                </td>
                                <td><?php echo $u['id']; ?></td>
                                <td>
                                    <div class="d-flex align-items-center">
                                        <?php if ($u['avatar_url']): ?>
                                            <img src="<?php echo htmlspecialchars($u['avatar_url']); ?>" 
                                                 class="rounded-circle me-2" 
                                                 alt="Avatar" 
                                                 style="width: 32px; height: 32px; object-fit: cover;">
                                        <?php else: ?>
                                            <div class="rounded-circle bg-primary d-flex align-items-center justify-content-center me-2" 
                                                 style="width: 32px; height: 32px;">
                                                <span class="text-white small">
                                                    <?php echo strtoupper(substr($u['username'], 0, 1)); ?>
                                                </span>
                                            </div>
                                        <?php endif; ?>
                                        <div>
                                            <strong><?php echo htmlspecialchars($u['username']); ?></strong>
                                            <div class="small text-muted">
                                                <?php echo htmlspecialchars($u['first_name'] . ' ' . $u['last_name']); ?>
                                            </div>
                                        </div>
                                    </div>
                                </td>
                                <td>
                                    <?php echo htmlspecialchars($u['email']); ?>
                                    <?php if ($u['email_verified']): ?>
                                        <span class="badge bg-success ms-1" title="Email vérifié">
                                            <i class="fas fa-check-circle"></i>
                                        </span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <span class="badge bg-<?php echo $u['role'] === 'admin' ? 'danger' : ($u['role'] === 'moderator' ? 'warning' : 'primary'); ?>">
                                        <?php echo ucfirst($u['role']); ?>
                                    </span>
                                </td>
                                <td>
                                    <?php if ($u['is_active']): ?>
                                        <span class="badge bg-success">Actif</span>
                                    <?php else: ?>
                                        <span class="badge bg-secondary">Inactif</span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <div class="small">
                                        <?php echo formatDate($u['created_at'], 'd/m/Y'); ?>
                                        <div class="text-muted">
                                            <?php echo formatDate($u['created_at'], 'H:i'); ?>
                                        </div>
                                    </div>
                                </td>
                                <td>
                                    <?php if ($u['last_login']): ?>
                                        <div class="small">
                                            <?php echo formatDate($u['last_login'], 'd/m/Y'); ?>
                                            <div class="text-muted">
                                                <?php echo formatDate($u['last_login'], 'H:i'); ?>
                                            </div>
                                        </div>
                                    <?php else: ?>
                                        <span class="text-muted small">Jamais</span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <span class="badge bg-<?php echo $u['provider'] === 'local' ? 'primary' : 'info'; ?>">
                                        <i class="fab fa-<?php echo $u['provider']; ?> me-1"></i>
                                        <?php echo ucfirst($u['provider']); ?>
                                    </span>
                                </td>
                                <td>
                                    <div class="btn-group btn-group-sm" role="group">
                                        <button type="button" 
                                                class="btn btn-outline-primary" 
                                                data-bs-toggle="modal" 
                                                data-bs-target="#editModal<?php echo $u['id']; ?>"
                                                title="Modifier">
                                            <i class="fas fa-edit"></i>
                                        </button>
                                        
                                        <button type="button" 
                                                class="btn btn-outline-info" 
                                                data-bs-toggle="modal" 
                                                data-bs-target="#viewModal<?php echo $u['id']; ?>"
                                                title="Détails">
                                            <i class="fas fa-eye"></i>
                                        </button>
                                        
                                        <div class="dropdown">
                                            <button class="btn btn-outline-secondary dropdown-toggle" 
                                                    type="button" 
                                                    data-bs-toggle="dropdown">
                                                <i class="fas fa-ellipsis-v"></i>
                                            </button>
                                            <ul class="dropdown-menu">
                                                <?php if ($u['is_active']): ?>
                                                    <li>
                                                        <form method="POST" action="" class="d-inline">
                                                            <?php echo csrfField('admin_users'); ?>
                                                            <input type="hidden" name="action" value="toggle_active">
                                                            <input type="hidden" name="user_id" value="<?php echo $u['id']; ?>">
                                                            <button type="submit" class="dropdown-item text-warning">
                                                                <i class="fas fa-ban me-2"></i>Désactiver
                                                            </button>
                                                        </form>
                                                    </li>
                                                <?php else: ?>
                                                    <li>
                                                        <form method="POST" action="" class="d-inline">
                                                            <?php echo csrfField('admin_users'); ?>
                                                            <input type="hidden" name="action" value="toggle_active">
                                                            <input type="hidden" name="user_id" value="<?php echo $u['id']; ?>">
                                                            <button type="submit" class="dropdown-item text-success">
                                                                <i class="fas fa-check me-2"></i>Activer
                                                            </button>
                                                        </form>
                                                    </li>
                                                <?php endif; ?>
                                                
                                                <li>
                                                    <form method="POST" action="" class="d-inline">
                                                        <?php echo csrfField('admin_users'); ?>
                                                        <input type="hidden" name="action" value="reset_password">
                                                        <input type="hidden" name="user_id" value="<?php echo $u['id']; ?>">
                                                        <button type="submit" class="dropdown-item text-info" 
                                                                onclick="return confirm('Générer un nouveau mot de passe pour cet utilisateur ?')">
                                                            <i class="fas fa-key me-2"></i>Réinitialiser MDP
                                                        </button>
                                                    </form>
                                                </li>
                                                
                                                <li><hr class="dropdown-divider"></li>
                                                
                                                <li>
                                                    <button type="button" 
                                                            class="dropdown-item text-danger" 
                                                            data-bs-toggle="modal" 
                                                            data-bs-target="#deleteModal<?php echo $u['id']; ?>">
                                                        <i class="fas fa-trash-alt me-2"></i>Supprimer
                                                    </button>
                                                </li>
                                            </ul>
                                        </div>
                                    </div>
                                    
                                    <!-- Modal Édition -->
                                    <div class="modal fade" id="editModal<?php echo $u['id']; ?>" tabindex="-1">
                                        <div class="modal-dialog">
                                            <div class="modal-content">
                                                <form method="POST" action="">
                                                    <?php echo csrfField('admin_users'); ?>
                                                    <input type="hidden" name="action" value="update_role">
                                                    <input type="hidden" name="user_id" value="<?php echo $u['id']; ?>">
                                                    
                                                    <div class="modal-header">
                                                        <h5 class="modal-title">Modifier l'utilisateur</h5>
                                                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                                                    </div>
                                                    <div class="modal-body">
                                                        <div class="mb-3">
                                                            <label class="form-label">Nom d'utilisateur</label>
                                                            <input type="text" class="form-control" value="<?php echo htmlspecialchars($u['username']); ?>" disabled>
                                                        </div>
                                                        <div class="mb-3">
                                                            <label class="form-label">Email</label>
                                                            <input type="text" class="form-control" value="<?php echo htmlspecialchars($u['email']); ?>" disabled>
                                                        </div>
                                                        <div class="mb-3">
                                                            <label class="form-label">Rôle</label>
                                                            <select class="form-select" name="role">
                                                                <option value="user" <?php echo $u['role'] === 'user' ? 'selected' : ''; ?>>Utilisateur</option>
                                                                <option value="moderator" <?php echo $u['role'] === 'moderator' ? 'selected' : ''; ?>>Modérateur</option>
                                                                <option value="admin" <?php echo $u['role'] === 'admin' ? 'selected' : ''; ?>>Administrateur</option>
                                                            </select>
                                                        </div>
                                                        <div class="mb-3">
                                                            <div class="form-check">
                                                                <input type="checkbox" 
                                                                       class="form-check-input" 
                                                                       id="emailVerified<?php echo $u['id']; ?>"
                                                                       <?php echo $u['email_verified'] ? 'checked' : ''; ?> disabled>
                                                                <label class="form-check-label" for="emailVerified<?php echo $u['id']; ?>">
                                                                    Email vérifié
                                                                </label>
                                                            </div>
                                                            <div class="form-check">
                                                                <input type="checkbox" 
                                                                       class="form-check-input" 
                                                                       id="isActive<?php echo $u['id']; ?>"
                                                                       <?php echo $u['is_active'] ? 'checked' : ''; ?> disabled>
                                                                <label class="form-check-label" for="isActive<?php echo $u['id']; ?>">
                                                                    Compte actif
                                                                </label>
                                                            </div>
                                                        </div>
                                                    </div>
                                                    <div class="modal-footer">
                                                        <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                                                        <button type="submit" class="btn btn-primary">Enregistrer</button>
                                                    </div>
                                                </form>
                                            </div>
                                        </div>
                                    </div>
                                    
                                    <!-- Modal Détails -->
                                    <div class="modal fade" id="viewModal<?php echo $u['id']; ?>" tabindex="-1">
                                        <div class="modal-dialog modal-lg">
                                            <div class="modal-content">
                                                <div class="modal-header">
                                                    <h5 class="modal-title">Détails de l'utilisateur</h5>
                                                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                                                </div>
                                                <div class="modal-body">
                                                    <div class="row">
                                                        <div class="col-md-4 text-center">
                                                            <?php if ($u['avatar_url']): ?>
                                                                <img src="<?php echo htmlspecialchars($u['avatar_url']); ?>" 
                                                                     class="img-thumbnail rounded-circle mb-3" 
                                                                     alt="Avatar" 
                                                                     style="width: 150px; height: 150px; object-fit: cover;">
                                                            <?php else: ?>
                                                                <div class="rounded-circle bg-primary d-flex align-items-center justify-content-center mx-auto mb-3" 
                                                                     style="width: 150px; height: 150px;">
                                                                    <span class="text-white display-4">
                                                                        <?php echo strtoupper(substr($u['username'], 0, 1)); ?>
                                                                    </span>
                                                                </div>
                                                            <?php endif; ?>
                                                        </div>
                                                        <div class="col-md-8">
                                                            <table class="table table-sm">
                                                                <tr>
                                                                    <th width="40%">ID:</th>
                                                                    <td><?php echo $u['id']; ?></td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Nom d'utilisateur:</th>
                                                                    <td><?php echo htmlspecialchars($u['username']); ?></td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Email:</th>
                                                                    <td><?php echo htmlspecialchars($u['email']); ?></td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Nom complet:</th>
                                                                    <td><?php echo htmlspecialchars($u['first_name'] . ' ' . $u['last_name']); ?></td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Téléphone:</th>
                                                                    <td><?php echo htmlspecialchars($u['phone'] ?? 'Non renseigné'); ?></td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Localisation:</th>
                                                                    <td><?php echo htmlspecialchars($u['location'] ?? 'Non renseignée'); ?></td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Site web:</th>
                                                                    <td><?php echo htmlspecialchars($u['website'] ?? 'Non renseigné'); ?></td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Rôle:</th>
                                                                    <td>
                                                                        <span class="badge bg-<?php echo $u['role'] === 'admin' ? 'danger' : ($u['role'] === 'moderator' ? 'warning' : 'primary'); ?>">
                                                                            <?php echo ucfirst($u['role']); ?>
                                                                        </span>
                                                                    </td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Statut:</th>
                                                                    <td>
                                                                        <?php if ($u['is_active']): ?>
                                                                            <span class="badge bg-success">Actif</span>
                                                                        <?php else: ?>
                                                                            <span class="badge bg-secondary">Inactif</span>
                                                                        <?php endif; ?>
                                                                    </td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Email vérifié:</th>
                                                                    <td>
                                                                        <?php if ($u['email_verified']): ?>
                                                                            <span class="badge bg-success">Oui</span>
                                                                        <?php else: ?>
                                                                            <span class="badge bg-warning">Non</span>
                                                                        <?php endif; ?>
                                                                    </td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Fournisseur:</th>
                                                                    <td>
                                                                        <span class="badge bg-info">
                                                                            <i class="fab fa-<?php echo $u['provider']; ?> me-1"></i>
                                                                            <?php echo ucfirst($u['provider']); ?>
                                                                        </span>
                                                                    </td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Date d'inscription:</th>
                                                                    <td><?php echo formatDate($u['created_at'], 'd/m/Y H:i:s'); ?></td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Dernière connexion:</th>
                                                                    <td>
                                                                        <?php if ($u['last_login']): ?>
                                                                            <?php echo formatDate($u['last_login'], 'd/m/Y H:i:s'); ?>
                                                                        <?php else: ?>
                                                                            <span class="text-muted">Jamais</span>
                                                                        <?php endif; ?>
                                                                    </td>
                                                                </tr>
                                                                <tr>
                                                                    <th>Dernière activité:</th>
                                                                    <td>
                                                                        <?php if ($u['last_activity']): ?>
                                                                            <?php echo formatDate($u['last_activity'], 'd/m/Y H:i:s'); ?>
                                                                        <?php else: ?>
                                                                            <span class="text-muted">Aucune</span>
                                                                        <?php endif; ?>
                                                                    </td>
                                                                </tr>
                                                            </table>
                                                        </div>
                                                    </div>
                                                </div>
                                                <div class="modal-footer">
                                                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Fermer</button>
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                    
                                    <!-- Modal Suppression -->
                                    <div class="modal fade" id="deleteModal<?php echo $u['id']; ?>" tabindex="-1">
                                        <div class="modal-dialog">
                                            <div class="modal-content">
                                                <form method="POST" action="">
                                                    <?php echo csrfField('admin_users'); ?>
                                                    <input type="hidden" name="action" value="delete_user">
                                                    <input type="hidden" name="user_id" value="<?php echo $u['id']; ?>">
                                                    
                                                    <div class="modal-header bg-danger text-white">
                                                        <h5 class="modal-title">
                                                            <i class="fas fa-exclamation-triangle me-2"></i>Confirmer la suppression
                                                        </h5>
                                                        <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                                                    </div>
                                                    <div class="modal-body">
                                                        <div class="alert alert-danger">
                                                            <p><strong>Attention !</strong> Cette action est irréversible.</p>
                                                            <p>L'utilisateur <strong><?php echo htmlspecialchars($u['username']); ?></strong> sera désactivé et ses données seront marquées comme supprimées.</p>
                                                        </div>
                                                        <div class="mb-3">
                                                            <label for="confirmDelete<?php echo $u['id']; ?>" class="form-label">
                                                                Tapez "SUPPRIMER" pour confirmer
                                                            </label>
                                                            <input type="text" 
                                                                   class="form-control" 
                                                                   id="confirmDelete<?php echo $u['id']; ?>" 
                                                                   name="confirm"
                                                                   required
                                                                   placeholder="SUPPRIMER">
                                                        </div>
                                                    </div>
                                                    <div class="modal-footer">
                                                        <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                                                        <button type="submit" class="btn btn-danger">Supprimer définitivement</button>
                                                    </div>
                                                </form>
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
    </form>
</div>

<!-- Modal Export -->
<div class="modal fade" id="exportModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <form method="POST" action="export-users.php" target="_blank">
                <?php echo csrfField('admin_users'); ?>
                
                <div class="modal-header">
                    <h5 class="modal-title">
                        <i class="fas fa-file-export me-2"></i>Exporter les utilisateurs
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <div class="mb-3">
                        <label class="form-label">Format</label>
                        <select class="form-select" name="format">
                            <option value="csv">CSV (Excel)</option>
                            <option value="json">JSON</option>
                            <option value="xml">XML</option>
                            <option value="pdf">PDF</option>
                        </select>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Champs à inclure</label>
                        <div class="row">
                            <div class="col-md-6">
                                <div class="form-check">
                                    <input type="checkbox" class="form-check-input" name="fields[]" value="id" checked>
                                    <label class="form-check-label">ID</label>
                                </div>
                                <div class="form-check">
                                    <input type="checkbox" class="form-check-input" name="fields[]" value="username" checked>
                                    <label class="form-check-label">Nom d'utilisateur</label>
                                </div>
                                <div class="form-check">
                                    <input type="checkbox" class="form-check-input" name="fields[]" value="email" checked>
                                    <label class="form-check-label">Email</label>
                                </div>
                                <div class="form-check">
                                    <input type="checkbox" class="form-check-input" name="fields[]" value="role" checked>
                                    <label class="form-check-label">Rôle</label>
                                </div>
                            </div>
                            <div class="col-md-6">
                                <div class="form-check">
                                    <input type="checkbox" class="form-check-input" name="fields[]" value="created_at" checked>
                                    <label class="form-check-label">Date d'inscription</label>
                                </div>
                                <div class="form-check">
                                    <input type="checkbox" class="form-check-input" name="fields[]" value="last_login">
                                    <label class="form-check-label">Dernière connexion</label>
                                </div>
                                <div class="form-check">
                                    <input type="checkbox" class="form-check-input" name="fields[]" value="provider">
                                    <label class="form-check-label">Fournisseur</label>
                                </div>
                                <div class="form-check">
                                    <input type="checkbox" class="form-check-input" name="fields[]" value="is_active">
                                    <label class="form-check-label">Statut</label>
                                </div>
                            </div>
                        </div>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Filtres actuels</label>
                        <div class="form-text">
                            <?php 
                            $filters = [];
                            if ($search) $filters[] = "Recherche: $search";
                            if ($roleFilter) $filters[] = "Rôle: $roleFilter";
                            if ($statusFilter) $filters[] = "Statut: $statusFilter";
                            if ($verifiedFilter) $filters[] = "Vérifié: $verifiedFilter";
                            if ($providerFilter) $filters[] = "Fournisseur: $providerFilter";
                            
                            echo empty($filters) ? 'Aucun filtre' : implode(', ', $filters);
                            ?>
                        </div>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-success">
                        <i class="fas fa-download me-2"></i>Exporter
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
// Gestion de la sélection multiple
document.addEventListener('DOMContentLoaded', function() {
    const selectAllCheckbox = document.getElementById('selectAllCheckbox');
    const userCheckboxes = document.querySelectorAll('.user-checkbox');
    const selectedCount = document.getElementById('selectedCount');
    const bulkSubmit = document.getElementById('bulkSubmit');
    const bulkAction = document.getElementById('bulkAction');
    const selectAllButton = document.getElementById('selectAll');
    
    // Mettre à jour le compteur
    function updateSelectedCount() {
        const selected = document.querySelectorAll('.user-checkbox:checked');
        selectedCount.textContent = selected.length + ' sélectionné(s)';
        bulkSubmit.disabled = selected.length === 0 || !bulkAction.value;
    }
    
    // Sélectionner/désélectionner tous
    selectAllCheckbox.addEventListener('change', function() {
        userCheckboxes.forEach(checkbox => {
            checkbox.checked = this.checked;
        });
        updateSelectedCount();
    });
    
    // Bouton "Tout sélectionner"
    selectAllButton.addEventListener('click', function() {
        const allChecked = Array.from(userCheckboxes).every(cb => cb.checked);
        userCheckboxes.forEach(checkbox => {
            checkbox.checked = !allChecked;
        });
        selectAllCheckbox.checked = !allChecked;
        updateSelectedCount();
    });
    
    // Mettre à jour la case "sélectionner tout"
    userCheckboxes.forEach(checkbox => {
        checkbox.addEventListener('change', function() {
            selectAllCheckbox.checked = Array.from(userCheckboxes).every(cb => cb.checked);
            updateSelectedCount();
        });
    });
    
    // Activer/désactiver le bouton d'action groupée
    bulkAction.addEventListener('change', updateSelectedCount);
    
    // Confirmation pour les actions groupées
    document.getElementById('bulkForm').addEventListener('submit', function(e) {
        const action = bulkAction.value;
        const selected = document.querySelectorAll('.user-checkbox:checked').length;
        
        if (selected === 0) {
            e.preventDefault();
            alert('Veuillez sélectionner au moins un utilisateur.');
            return false;
        }
        
        let message = '';
        switch (action) {
            case 'delete':
                message = `Êtes-vous sûr de vouloir supprimer ${selected} utilisateur(s) ?`;
                break;
            case 'deactivate':
                message = `Êtes-vous sûr de vouloir désactiver ${selected} utilisateur(s) ?`;
                break;
            case 'activate':
                message = `Êtes-vous sûr de vouloir activer ${selected} utilisateur(s) ?`;
                break;
            default:
                message = `Êtes-vous sûr de vouloir exécuter cette action sur ${selected} utilisateur(s) ?`;
        }
        
        if (!confirm(message)) {
            e.preventDefault();
            return false;
        }
        
        return true;
    });
    
    // Initialiser le compteur
    updateSelectedCount();
    
    // Auto-focus sur la recherche
    const searchInput = document.getElementById('search');
    if (searchInput && !searchInput.value) {
        searchInput.focus();
    }
});

// Tooltips
document.addEventListener('DOMContentLoaded', function() {
    const tooltipTriggerList = [].slice.call(document.querySelectorAll('[title]'));
    tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });
});
</script>

<?php
// Inclure le pied de page
include '../includes/footer.php';
?>
