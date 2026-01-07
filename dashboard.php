<?php
// dashboard.php
require_once 'includes/config.php';
require_once 'includes/functions.php';

// Vérifier la connexion
requireLogin();

// Récupérer les informations de l'utilisateur
$user = getUser();
if (!$user) {
    logout();
    redirect('login.php');
}

// Récupérer les sessions actives
$activeSessions = db()->fetchAll(
    "SELECT * FROM user_sessions 
     WHERE user_id = ? AND expires_at > NOW() 
     ORDER BY created_at DESC",
    [$user['id']]
);

// Récupérer les statistiques
$stats = [
    'total_sessions' => count($activeSessions),
    'total_logins' => db()->count('user_sessions', 'user_id = ?', [$user['id']]),
    'last_login' => $user['last_login'] ?? 'Jamais',
    'account_age' => date_diff(
        new DateTime($user['created_at']),
        new DateTime()
    )->format('%a jours')
];

// Mettre à jour la dernière activité
db()->execute(
    "UPDATE users SET last_activity = NOW() WHERE id = ?",
    [$user['id']]
);

// Traitement des actions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';
    $csrfToken = $_POST['csrf_token'] ?? '';
    
    if (validateCsrfToken($csrfToken, 'dashboard')) {
        switch ($action) {
            case 'update_profile':
                // Mettre à jour le profil
                $firstName = sanitize($_POST['first_name'] ?? '');
                $lastName = sanitize($_POST['last_name'] ?? '');
                $bio = sanitize($_POST['bio'] ?? '');
                
                db()->execute(
                    "UPDATE users SET first_name = ?, last_name = ?, bio = ?, updated_at = NOW() WHERE id = ?",
                    [$firstName, $lastName, $bio, $user['id']]
                );
                
                addFlash('success', 'Profil mis à jour avec succès !');
                redirect('dashboard.php');
                break;
                
            case 'update_email':
                $newEmail = sanitize($_POST['email'] ?? '', 'email');
                
                if (validateEmail($newEmail)) {
                    // Vérifier si l'email est déjà utilisé
                    if (!db()->exists('users', 'email = ? AND id != ?', [$newEmail, $user['id']])) {
                        // Générer un token de vérification
                        $verificationToken = generateSecureToken();
                        
                        db()->execute(
                            "UPDATE users SET 
                             email = ?, 
                             email_verified = FALSE,
                             verification_token = ?,
                             verification_expires = ?,
                             updated_at = NOW() 
                             WHERE id = ?",
                            [$newEmail, $verificationToken, dateAdd(24, 'HOUR'), $user['id']]
                        );
                        
                        // Envoyer l'email de vérification
                        sendVerificationEmail($newEmail, $verificationToken);
                        
                        addFlash('success', 'Email mis à jour. Un email de vérification a été envoyé.');
                    } else {
                        addFlash('error', 'Cet email est déjà utilisé par un autre compte.');
                    }
                } else {
                    addFlash('error', 'Adresse email invalide.');
                }
                redirect('dashboard.php');
                break;
                
            case 'change_password':
                $currentPassword = $_POST['current_password'] ?? '';
                $newPassword = $_POST['new_password'] ?? '';
                $confirmPassword = $_POST['confirm_password'] ?? '';
                
                if (verifyPassword($currentPassword, $user['password_hash'])) {
                    if ($newPassword === $confirmPassword) {
                        $passwordStrength = passwordStrength($newPassword);
                        
                        if ($passwordStrength['strength'] !== 'weak') {
                            db()->execute(
                                "UPDATE users SET password_hash = ?, updated_at = NOW() WHERE id = ?",
                                [hashPassword($newPassword), $user['id']]
                            );
                            
                            // Invalider toutes les sessions sauf la session actuelle
                            db()->execute(
                                "DELETE FROM user_sessions WHERE user_id = ? AND session_token != ?",
                                [$user['id'], $_SESSION['user_token']]
                            );
                            
                            addFlash('success', 'Mot de passe mis à jour avec succès !');
                        } else {
                            addFlash('error', $passwordStrength['message']);
                        }
                    } else {
                        addFlash('error', 'Les nouveaux mots de passe ne correspondent pas.');
                    }
                } else {
                    addFlash('error', 'Mot de passe actuel incorrect.');
                }
                redirect('dashboard.php');
                break;
                
            case 'terminate_session':
                $sessionId = intval($_POST['session_id'] ?? 0);
                
                if ($sessionId > 0) {
                    db()->execute(
                        "DELETE FROM user_sessions WHERE id = ? AND user_id = ?",
                        [$sessionId, $user['id']]
                    );
                    
                    addFlash('info', 'Session terminée avec succès.');
                }
                redirect('dashboard.php');
                break;
                
            case 'upload_avatar':
                // Gestion de l'upload d'avatar
                if (isset($_FILES['avatar']) && $_FILES['avatar']['error'] === UPLOAD_ERR_OK) {
                    $allowedTypes = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];
                    $maxSize = 5 * 1024 * 1024; // 5MB
                    
                    $fileInfo = finfo_open(FILEINFO_MIME_TYPE);
                    $mimeType = finfo_file($fileInfo, $_FILES['avatar']['tmp_name']);
                    finfo_close($fileInfo);
                    
                    if (in_array($mimeType, $allowedTypes) && $_FILES['avatar']['size'] <= $maxSize) {
                        $extension = pathinfo($_FILES['avatar']['name'], PATHINFO_EXTENSION);
                        $filename = 'avatar_' . $user['id'] . '_' . time() . '.' . $extension;
                        $uploadPath = 'uploads/avatars/' . $filename;
                        
                        if (move_uploaded_file($_FILES['avatar']['tmp_name'], $uploadPath)) {
                            // Supprimer l'ancien avatar s'il existe
                            if ($user['avatar_url'] && file_exists($user['avatar_url'])) {
                                unlink($user['avatar_url']);
                            }
                            
                            // Mettre à jour la base de données
                            db()->execute(
                                "UPDATE users SET avatar_url = ?, updated_at = NOW() WHERE id = ?",
                                [$uploadPath, $user['id']]
                            );
                            
                            addFlash('success', 'Avatar mis à jour avec succès !');
                        } else {
                            addFlash('error', 'Erreur lors de l\'upload du fichier.');
                        }
                    } else {
                        addFlash('error', 'Fichier invalide. Taille max: 5MB, formats: JPG, PNG, GIF, WebP.');
                    }
                }
                redirect('dashboard.php');
                break;
        }
    } else {
        addFlash('error', 'Erreur de sécurité. Veuillez réessayer.');
    }
}

// Inclure l'en-tête HTML
include 'includes/header.php';
?>

<div class="container-fluid py-4">
    <!-- Messages flash -->
    <?php echo displayFlashes(); ?>
    
    <div class="row">
        <!-- Sidebar -->
        <div class="col-lg-3 col-md-4 mb-4">
            <div class="card shadow-sm">
                <div class="card-body text-center">
                    <!-- Avatar -->
                    <div class="mb-3">
                        <?php if ($user['avatar_url']): ?>
                            <img src="<?php echo htmlspecialchars($user['avatar_url']); ?>" 
                                 class="rounded-circle img-thumbnail" 
                                 alt="Avatar" 
                                 style="width: 150px; height: 150px; object-fit: cover;">
                        <?php else: ?>
                            <div class="rounded-circle bg-primary d-inline-flex align-items-center justify-content-center" 
                                 style="width: 150px; height: 150px;">
                                <span class="text-white display-4">
                                    <?php echo strtoupper(substr($user['username'], 0, 1)); ?>
                                </span>
                            </div>
                        <?php endif; ?>
                        
                        <!-- Formulaire d'upload d'avatar -->
                        <form method="POST" action="" enctype="multipart/form-data" class="mt-2">
                            <?php echo csrfField('dashboard'); ?>
                            <input type="hidden" name="action" value="upload_avatar">
                            <div class="input-group input-group-sm">
                                <input type="file" 
                                       class="form-control form-control-sm" 
                                       name="avatar" 
                                       id="avatar" 
                                       accept="image/*">
                                <button type="submit" class="btn btn-primary btn-sm">
                                    <i class="fas fa-upload"></i>
                                </button>
                            </div>
                        </form>
                    </div>
                    
                    <!-- Informations utilisateur -->
                    <h4 class="mb-1"><?php echo htmlspecialchars($user['first_name'] . ' ' . $user['last_name']); ?></h4>
                    <p class="text-muted mb-2">@<?php echo htmlspecialchars($user['username']); ?></p>
                    <p class="mb-3">
                        <span class="badge bg-<?php echo $user['provider'] === 'local' ? 'primary' : 'info'; ?>">
                            <i class="fas fa-<?php echo $user['provider'] === 'google' ? 'google' : ($user['provider'] === 'facebook' ? 'facebook' : ($user['provider'] === 'microsoft' ? 'microsoft' : 'user')); ?> me-1"></i>
                            <?php echo ucfirst($user['provider']); ?>
                        </span>
                        <?php if ($user['email_verified']): ?>
                            <span class="badge bg-success">
                                <i class="fas fa-check-circle me-1"></i>Email vérifié
                            </span>
                        <?php else: ?>
                            <span class="badge bg-warning">
                                <i class="fas fa-exclamation-circle me-1"></i>Email non vérifié
                            </span>
                        <?php endif; ?>
                    </p>
                    
                    <!-- Statistiques -->
                    <div class="list-group list-group-flush">
                        <div class="list-group-item d-flex justify-content-between align-items-center">
                            <span><i class="fas fa-calendar-day me-2"></i>Membre depuis</span>
                            <span class="badge bg-light text-dark"><?php echo formatDate($user['created_at'], 'd/m/Y'); ?></span>
                        </div>
                        <div class="list-group-item d-flex justify-content-between align-items-center">
                            <span><i class="fas fa-sign-in-alt me-2"></i>Dernière connexion</span>
                            <span class="badge bg-light text-dark"><?php echo $user['last_login'] ? formatDate($user['last_login'], 'd/m/Y H:i') : 'Jamais'; ?></span>
                        </div>
                        <div class="list-group-item d-flex justify-content-between align-items-center">
                            <span><i class="fas fa-users me-2"></i>Sessions actives</span>
                            <span class="badge bg-primary"><?php echo $stats['total_sessions']; ?></span>
                        </div>
                    </div>
                </div>
            </div>
            
            <!-- Navigation -->
            <div class="card shadow-sm mt-3">
                <div class="card-header bg-light">
                    <h6 class="mb-0"><i class="fas fa-cog me-2"></i>Navigation</h6>
                </div>
                <div class="list-group list-group-flush">
                    <a href="#profile" class="list-group-item list-group-item-action active" data-bs-toggle="tab">
                        <i class="fas fa-user me-2"></i>Mon profil
                    </a>
                    <a href="#security" class="list-group-item list-group-item-action" data-bs-toggle="tab">
                        <i class="fas fa-shield-alt me-2"></i>Sécurité
                    </a>
                    <a href="#sessions" class="list-group-item list-group-item-action" data-bs-toggle="tab">
                        <i class="fas fa-desktop me-2"></i>Sessions actives
                    </a>
                    <?php if ($user['role'] === 'admin'): ?>
                    <a href="#admin" class="list-group-item list-group-item-action" data-bs-toggle="tab">
                        <i class="fas fa-crown me-2"></i>Administration
                    </a>
                    <?php endif; ?>
                    <a href="logout.php" class="list-group-item list-group-item-action text-danger">
                        <i class="fas fa-sign-out-alt me-2"></i>Déconnexion
                    </a>
                    <a href="logout.php?everywhere=1" class="list-group-item list-group-item-action text-danger">
                        <i class="fas fa-sign-out-alt me-2"></i>Déconnexion de tous les appareils
                    </a>
                </div>
            </div>
        </div>
        
        <!-- Contenu principal -->
        <div class="col-lg-9 col-md-8">
            <!-- Onglets -->
            <div class="tab-content">
                <!-- Onglet Profil -->
                <div class="tab-pane fade show active" id="profile">
                    <div class="card shadow-sm">
                        <div class="card-header bg-primary text-white">
                            <h5 class="mb-0"><i class="fas fa-user-edit me-2"></i>Modifier mon profil</h5>
                        </div>
                        <div class="card-body">
                            <form method="POST" action="">
                                <?php echo csrfField('dashboard'); ?>
                                <input type="hidden" name="action" value="update_profile">
                                
                                <div class="row">
                                    <div class="col-md-6 mb-3">
                                        <label for="first_name" class="form-label">Prénom</label>
                                        <input type="text" 
                                               class="form-control" 
                                               id="first_name" 
                                               name="first_name"
                                               value="<?php echo htmlspecialchars($user['first_name']); ?>"
                                               required>
                                    </div>
                                    
                                    <div class="col-md-6 mb-3">
                                        <label for="last_name" class="form-label">Nom</label>
                                        <input type="text" 
                                               class="form-control" 
                                               id="last_name" 
                                               name="last_name"
                                               value="<?php echo htmlspecialchars($user['last_name']); ?>"
                                               required>
                                    </div>
                                </div>
                                
                                <div class="mb-3">
                                    <label for="username" class="form-label">Nom d'utilisateur</label>
                                    <input type="text" 
                                           class="form-control bg-light" 
                                           id="username" 
                                           value="<?php echo htmlspecialchars($user['username']); ?>"
                                           disabled>
                                    <small class="form-text text-muted">Le nom d'utilisateur ne peut pas être modifié.</small>
                                </div>
                                
                                <div class="mb-3">
                                    <label for="email" class="form-label">Adresse email</label>
                                    <div class="input-group">
                                        <input type="email" 
                                               class="form-control bg-light" 
                                               id="email" 
                                               value="<?php echo htmlspecialchars($user['email']); ?>"
                                               disabled>
                                        <button type="button" 
                                                class="btn btn-outline-primary" 
                                                data-bs-toggle="modal" 
                                                data-bs-target="#emailModal">
                                            <i class="fas fa-edit me-1"></i>Modifier
                                        </button>
                                    </div>
                                    <?php if (!$user['email_verified']): ?>
                                        <div class="alert alert-warning mt-2">
                                            <i class="fas fa-exclamation-triangle me-2"></i>
                                            Votre email n'est pas vérifié. 
                                            <a href="verify-email.php" class="alert-link">Cliquez ici pour vérifier</a>
                                        </div>
                                    <?php endif; ?>
                                </div>
                                
                                <div class="mb-3">
                                    <label for="bio" class="form-label">Bio</label>
                                    <textarea class="form-control" 
                                              id="bio" 
                                              name="bio" 
                                              rows="3"
                                              placeholder="Parlez-nous un peu de vous..."><?php echo htmlspecialchars($user['bio'] ?? ''); ?></textarea>
                                </div>
                                
                                <button type="submit" class="btn btn-primary">
                                    <i class="fas fa-save me-2"></i>Enregistrer les modifications
                                </button>
                            </form>
                        </div>
                    </div>
                </div>
                
                <!-- Onglet Sécurité -->
                <div class="tab-pane fade" id="security">
                    <div class="card shadow-sm">
                        <div class="card-header bg-warning text-dark">
                            <h5 class="mb-0"><i class="fas fa-shield-alt me-2"></i>Sécurité du compte</h5>
                        </div>
                        <div class="card-body">
                            <!-- Changement de mot de passe -->
                            <div class="mb-4">
                                <h6 class="border-bottom pb-2 mb-3">
                                    <i class="fas fa-key me-2"></i>Changer le mot de passe
                                </h6>
                                <form method="POST" action="" id="passwordForm">
                                    <?php echo csrfField('dashboard'); ?>
                                    <input type="hidden" name="action" value="change_password">
                                    
                                    <div class="mb-3">
                                        <label for="current_password" class="form-label">Mot de passe actuel</label>
                                        <input type="password" 
                                               class="form-control" 
                                               id="current_password" 
                                               name="current_password"
                                               required>
                                    </div>
                                    
                                    <div class="mb-3">
                                        <label for="new_password" class="form-label">Nouveau mot de passe</label>
                                        <input type="password" 
                                               class="form-control" 
                                               id="new_password" 
                                               name="new_password"
                                               required
                                               minlength="8">
                                        <div class="progress mt-2" style="height: 5px;">
                                            <div id="newPasswordStrength" class="progress-bar" role="progressbar"></div>
                                        </div>
                                        <small id="newPasswordHelp" class="form-text text-muted"></small>
                                    </div>
                                    
                                    <div class="mb-3">
                                        <label for="confirm_password" class="form-label">Confirmer le nouveau mot de passe</label>
                                        <input type="password" 
                                               class="form-control" 
                                               id="confirm_password" 
                                               name="confirm_password"
                                               required
                                               minlength="8">
                                        <div id="passwordMatch" class="mt-1"></div>
                                    </div>
                                    
                                    <button type="submit" class="btn btn-warning">
                                        <i class="fas fa-sync-alt me-2"></i>Changer le mot de passe
                                    </button>
                                </form>
                            </div>
                            
                            <!-- Authentification à deux facteurs -->
                            <div class="mb-4">
                                <h6 class="border-bottom pb-2 mb-3">
                                    <i class="fas fa-mobile-alt me-2"></i>Authentification à deux facteurs (2FA)
                                </h6>
                                <div class="alert alert-info">
                                    <i class="fas fa-info-circle me-2"></i>
                                    L'authentification à deux facteurs n'est pas encore activée.
                                    <a href="#" class="alert-link">Activer la 2FA</a>
                                </div>
                            </div>
                            
                            <!-- Connexions récentes -->
                            <div>
                                <h6 class="border-bottom pb-2 mb-3">
                                    <i class="fas fa-history me-2"></i>Activité récente
                                </h6>
                                <div class="table-responsive">
                                    <table class="table table-sm">
                                        <thead>
                                            <tr>
                                                <th>Date</th>
                                                <th>IP</th>
                                                <th>Appareil</th>
                                                <th>Statut</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            <?php
                                            $recentLogins = db()->fetchAll(
                                                "SELECT * FROM login_attempts 
                                                 WHERE email = ? 
                                                 ORDER BY attempted_at DESC 
                                                 LIMIT 5",
                                                [$user['email']]
                                            );
                                            
                                            foreach ($recentLogins as $login):
                                            ?>
                                            <tr class="<?php echo $login['success'] ? 'table-success' : 'table-danger'; ?>">
                                                <td><?php echo formatDate($login['attempted_at'], 'd/m H:i'); ?></td>
                                                <td><?php echo htmlspecialchars($login['ip_address']); ?></td>
                                                <td><?php echo truncate($login['user_agent'], 30); ?></td>
                                                <td>
                                                    <?php if ($login['success']): ?>
                                                        <span class="badge bg-success">Réussie</span>
                                                    <?php else: ?>
                                                        <span class="badge bg-danger">Échouée</span>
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
                
                <!-- Onglet Sessions -->
                <div class="tab-pane fade" id="sessions">
                    <div class="card shadow-sm">
                        <div class="card-header bg-info text-white">
                            <h5 class="mb-0"><i class="fas fa-desktop me-2"></i>Sessions actives</h5>
                        </div>
                        <div class="card-body">
                            <div class="alert alert-info">
                                <i class="fas fa-info-circle me-2"></i>
                                Vous avez <?php echo $stats['total_sessions']; ?> session(s) active(s).
                            </div>
                            
                            <div class="table-responsive">
                                <table class="table table-hover">
                                    <thead>
                                        <tr>
                                            <th>Appareil</th>
                                            <th>IP</th>
                                            <th>Début de session</th>
                                            <th>Expiration</th>
                                            <th>Actions</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        <?php foreach ($activeSessions as $session): ?>
                                        <tr class="<?php echo $session['session_token'] === $_SESSION['user_token'] ? 'table-primary' : ''; ?>">
                                            <td>
                                                <?php 
                                                $userAgent = $session['user_agent'];
                                                $device = 'Inconnu';
                                                
                                                if (strpos($userAgent, 'Mobile') !== false) {
                                                    $device = '<i class="fas fa-mobile-alt me-1"></i> Mobile';
                                                } elseif (strpos($userAgent, 'Tablet') !== false) {
                                                    $device = '<i class="fas fa-tablet-alt me-1"></i> Tablet';
                                                } else {
                                                    $device = '<i class="fas fa-desktop me-1"></i> Desktop';
                                                }
                                                
                                                echo $device;
                                                ?>
                                            </td>
                                            <td><?php echo htmlspecialchars($session['ip_address']); ?></td>
                                            <td><?php echo formatDate($session['created_at'], 'd/m/Y H:i'); ?></td>
                                            <td><?php echo formatDate($session['expires_at'], 'd/m/Y H:i'); ?></td>
                                            <td>
                                                <?php if ($session['session_token'] !== $_SESSION['user_token']): ?>
                                                <form method="POST" action="" style="display: inline;">
                                                    <?php echo csrfField('dashboard'); ?>
                                                    <input type="hidden" name="action" value="terminate_session">
                                                    <input type="hidden" name="session_id" value="<?php echo $session['id']; ?>">
                                                    <button type="submit" class="btn btn-sm btn-danger">
                                                        <i class="fas fa-times"></i> Terminer
                                                    </button>
                                                </form>
                                                <?php else: ?>
                                                <span class="badge bg-primary">
                                                    <i class="fas fa-check"></i> Actuelle
                                                </span>
                                                <?php endif; ?>
                                            </td>
                                        </tr>
                                        <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                            
                            <div class="d-grid gap-2 d-md-flex justify-content-md-end">
                                <a href="logout.php?everywhere=1" class="btn btn-danger">
                                    <i class="fas fa-sign-out-alt me-2"></i>Déconnecter toutes les sessions
                                </a>
                            </div>
                        </div>
                    </div>
                </div>
                
                <!-- Onglet Admin (si admin) -->
                <?php if ($user['role'] === 'admin'): ?>
                <div class="tab-pane fade" id="admin">
                    <div class="card shadow-sm">
                        <div class="card-header bg-dark text-white">
                            <h5 class="mb-0"><i class="fas fa-crown me-2"></i>Administration</h5>
                        </div>
                        <div class="card-body">
                            <div class="row">
                                <div class="col-md-4 mb-3">
                                    <div class="card bg-primary text-white">
                                        <div class="card-body text-center">
                                            <h2 class="display-4">
                                                <?php echo db()->count('users'); ?>
                                            </h2>
                                            <p class="card-text">Utilisateurs</p>
                                        </div>
                                    </div>
                                </div>
                                <div class="col-md-4 mb-3">
                                    <div class="card bg-success text-white">
                                        <div class="card-body text-center">
                                            <h2 class="display-4">
                                                <?php echo db()->count('users', 'email_verified = TRUE'); ?>
                                            </h2>
                                            <p class="card-text">Emails vérifiés</p>
                                        </div>
                                    </div>
                                </div>
                                <div class="col-md-4 mb-3">
                                    <div class="card bg-info text-white">
                                        <div class="card-body text-center">
                                            <h2 class="display-4">
                                                <?php echo db()->count('login_attempts', 'DATE(attempted_at) = CURDATE()'); ?>
                                            </h2>
                                            <p class="card-text">Connexions aujourd'hui</p>
                                        </div>
                                    </div>
                                </div>
                            </div>
                            
                            <div class="mt-4">
                                <h6 class="border-bottom pb-2 mb-3">
                                    <i class="fas fa-users me-2"></i>Gestion des utilisateurs
                                </h6>
                                <a href="admin/users.php" class="btn btn-dark">
                                    <i class="fas fa-users-cog me-2"></i>Gérer les utilisateurs
                                </a>
                                <a href="admin/logs.php" class="btn btn-outline-dark">
                                    <i class="fas fa-clipboard-list me-2"></i>Voir les logs
                                </a>
                            </div>
                        </div>
                    </div>
                </div>
                <?php endif; ?>
            </div>
        </div>
    </div>
</div>

<!-- Modal pour modifier l'email -->
<div class="modal fade" id="emailModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h5 class="modal-title">Modifier l'adresse email</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <form method="POST" action="">
                <?php echo csrfField('dashboard'); ?>
                <input type="hidden" name="action" value="update_email">
                
                <div class="modal-body">
                    <div class="mb-3">
                        <label for="new_email" class="form-label">Nouvelle adresse email</label>
                        <input type="email" 
                               class="form-control" 
                               id="new_email" 
                               name="email"
                               value="<?php echo htmlspecialchars($user['email']); ?>"
                               required>
                        <div class="form-text">
                            Un email de vérification sera envoyé à cette adresse.
                        </div>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-primary">Modifier l'email</button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
// Gestion des onglets
document.querySelectorAll('.list-group-item[data-bs-toggle="tab"]').forEach(function(item) {
    item.addEventListener('click', function(e) {
        e.preventDefault();
        
        // Retirer la classe active de tous les items
        document.querySelectorAll('.list-group-item').forEach(function(i) {
            i.classList.remove('active');
        });
        
        // Ajouter la classe active à l'item cliqué
        this.classList.add('active');
        
        // Activer l'onglet correspondant
        const target = this.getAttribute('href');
        const tab = new bootstrap.Tab(this);
        tab.show();
    });
});

// Validation du mot de passe en temps réel
document.getElementById('new_password').addEventListener('input', function() {
    const password = this.value;
    const strengthBar = document.getElementById('newPasswordStrength');
    const helpText = document.getElementById('newPasswordHelp');
    
    let strength = 0;
    
    // Longueur
    if (password.length >= 8) strength += 20;
    if (password.length >= 12) strength += 20;
    
    // Complexité
    if (/[A-Z]/.test(password)) strength += 20;
    if (/[0-9]/.test(password)) strength += 20;
    if (/[^A-Za-z0-9]/.test(password)) strength += 20;
    
    // Mettre à jour la barre
    strengthBar.style.width = strength + '%';
    
    // Changer la couleur
    if (strength < 40) {
        strengthBar.className = 'progress-bar bg-danger';
        helpText.textContent = 'Mot de passe faible';
    } else if (strength < 80) {
        strengthBar.className = 'progress-bar bg-warning';
        helpText.textContent = 'Mot de passe moyen';
    } else {
        strengthBar.className = 'progress-bar bg-success';
        helpText.textContent = 'Mot de passe fort';
    }
});

// Vérification de la correspondance des mots de passe
document.getElementById('confirm_password').addEventListener('input', function() {
    const password = document.getElementById('new_password').value;
    const confirm = this.value;
    const matchDiv = document.getElementById('passwordMatch');
    
    if (confirm.length === 0) {
        matchDiv.innerHTML = '';
        return;
    }
    
    if (password === confirm) {
        matchDiv.innerHTML = '<span class="text-success"><i class="fas fa-check-circle me-1"></i>Les mots de passe correspondent</span>';
    } else {
        matchDiv.innerHTML = '<span class="text-danger"><i class="fas fa-times-circle me-1"></i>Les mots de passe ne correspondent pas</span>';
    }
});

// Validation du formulaire de changement de mot de passe
document.getElementById('passwordForm').addEventListener('submit', function(e) {
    const current = document.getElementById('current_password').value;
    const newPass = document.getElementById('new_password').value;
    const confirm = document.getElementById('confirm_password').value;
    
    if (newPass !== confirm) {
        e.preventDefault();
        alert('Les nouveaux mots de passe ne correspondent pas !');
        return false;
    }
    
    if (newPass.length < 8) {
        e.preventDefault();
        alert('Le nouveau mot de passe doit contenir au moins 8 caractères.');
        return false;
    }
    
    return true;
});

// Auto-refresh toutes les 5 minutes pour maintenir la session
setInterval(function() {
    fetch('keep-alive.php').catch(() => {});
}, 5 * 60 * 1000);
</script>

<?php
// Inclure le pied de page
include 'includes/footer.php';
?>
