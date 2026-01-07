<?php
// profile.php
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

// Initialiser les variables
$errors = [];
$success = false;

// Traitement du formulaire
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';
    $csrfToken = $_POST['csrf_token'] ?? '';
    
    if (!validateCsrfToken($csrfToken, 'profile')) {
        $errors['general'] = 'Erreur de sécurité. Veuillez réessayer.';
    } else {
        switch ($action) {
            case 'update_profile':
                // Mettre à jour les informations de base
                $firstName = sanitize($_POST['first_name'] ?? '');
                $lastName = sanitize($_POST['last_name'] ?? '');
                $bio = sanitize($_POST['bio'] ?? '');
                $phone = sanitize($_POST['phone'] ?? '');
                $location = sanitize($_POST['location'] ?? '');
                $website = sanitize($_POST['website'] ?? '');
                
                // Validation
                if (!empty($phone) && !preg_match('/^[0-9\s\-\+\(\)]{10,20}$/', $phone)) {
                    $errors['phone'] = 'Numéro de téléphone invalide';
                }
                
                if (!empty($website) && !filter_var($website, FILTER_VALIDATE_URL)) {
                    $errors['website'] = 'URL invalide';
                }
                
                if (empty($errors)) {
                    try {
                        db()->execute(
                            "UPDATE users SET 
                             first_name = ?, 
                             last_name = ?, 
                             bio = ?, 
                             phone = ?,
                             location = ?,
                             website = ?,
                             updated_at = NOW() 
                             WHERE id = ?",
                            [$firstName, $lastName, $bio, $phone, $location, $website, $user['id']]
                        );
                        
                        $success = true;
                        addFlash('success', 'Profil mis à jour avec succès !');
                        
                        // Mettre à jour les données de l'utilisateur
                        $user = getUser();
                        
                    } catch (Exception $e) {
                        error_log("Profile update error: " . $e->getMessage());
                        $errors['general'] = 'Erreur lors de la mise à jour du profil.';
                    }
                }
                break;
                
            case 'update_email':
                // Changer l'email
                $newEmail = sanitize($_POST['email'] ?? '', 'email');
                $password = $_POST['password'] ?? '';
                
                if (!validateEmail($newEmail)) {
                    $errors['email'] = 'Adresse email invalide';
                } elseif (!verifyPassword($password, $user['password_hash'])) {
                    $errors['password'] = 'Mot de passe incorrect';
                } elseif (db()->exists('users', 'email = ? AND id != ?', [$newEmail, $user['id']])) {
                    $errors['email'] = 'Cet email est déjà utilisé';
                } else {
                    // Générer un token de vérification
                    $verificationToken = generateSecureToken();
                    
                    try {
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
                        
                        $success = true;
                        addFlash('success', 'Email mis à jour. Un email de vérification a été envoyé.');
                        
                        // Mettre à jour les données de session
                        $_SESSION['email'] = $newEmail;
                        
                        // Recharger les données utilisateur
                        $user = getUser();
                        
                    } catch (Exception $e) {
                        error_log("Email update error: " . $e->getMessage());
                        $errors['general'] = 'Erreur lors de la mise à jour de l\'email.';
                    }
                }
                break;
                
            case 'change_password':
                // Changer le mot de passe
                $currentPassword = $_POST['current_password'] ?? '';
                $newPassword = $_POST['new_password'] ?? '';
                $confirmPassword = $_POST['confirm_password'] ?? '';
                
                if (!verifyPassword($currentPassword, $user['password_hash'])) {
                    $errors['current_password'] = 'Mot de passe actuel incorrect';
                } elseif (empty($newPassword)) {
                    $errors['new_password'] = 'Le nouveau mot de passe est requis';
                } elseif (strlen($newPassword) < 8) {
                    $errors['new_password'] = 'Le mot de passe doit contenir au moins 8 caractères';
                } elseif ($newPassword !== $confirmPassword) {
                    $errors['confirm_password'] = 'Les mots de passe ne correspondent pas';
                } else {
                    $passwordStrength = passwordStrength($newPassword);
                    if ($passwordStrength['strength'] === 'weak') {
                        $errors['new_password'] = $passwordStrength['message'];
                    } else {
                        try {
                            db()->execute(
                                "UPDATE users SET 
                                 password_hash = ?, 
                                 updated_at = NOW() 
                                 WHERE id = ?",
                                [hashPassword($newPassword), $user['id']]
                            );
                            
                            // Invalider toutes les sessions sauf la session actuelle
                            db()->execute(
                                "DELETE FROM user_sessions WHERE user_id = ? AND session_token != ?",
                                [$user['id'], $_SESSION['user_token']]
                            );
                            
                            // Envoyer une notification par email
                            sendEmail($user['email'], 
                                'Changement de mot de passe',
                                "Bonjour {$user['username']},<br><br>Votre mot de passe a été modifié avec succès.<br><br>Si vous n'êtes pas à l'origine de cette modification, veuillez nous contacter immédiatement."
                            );
                            
                            $success = true;
                            addFlash('success', 'Mot de passe changé avec succès !');
                            
                        } catch (Exception $e) {
                            error_log("Password change error: " . $e->getMessage());
                            $errors['general'] = 'Erreur lors du changement de mot de passe.';
                        }
                    }
                }
                break;
                
            case 'upload_avatar':
                // Upload d'avatar
                if (isset($_FILES['avatar']) && $_FILES['avatar']['error'] === UPLOAD_ERR_OK) {
                    $allowedTypes = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];
                    $maxSize = 5 * 1024 * 1024; // 5MB
                    
                    $fileInfo = finfo_open(FILEINFO_MIME_TYPE);
                    $mimeType = finfo_file($fileInfo, $_FILES['avatar']['tmp_name']);
                    finfo_close($fileInfo);
                    
                    if (!in_array($mimeType, $allowedTypes)) {
                        $errors['avatar'] = 'Format de fichier non autorisé. Formats acceptés: JPG, PNG, GIF, WebP.';
                    } elseif ($_FILES['avatar']['size'] > $maxSize) {
                        $errors['avatar'] = 'Fichier trop volumineux (max 5MB).';
                    } else {
                        // Générer un nom de fichier unique
                        $extension = pathinfo($_FILES['avatar']['name'], PATHINFO_EXTENSION);
                        $filename = 'avatar_' . $user['id'] . '_' . time() . '.' . $extension;
                        $uploadPath = 'uploads/avatars/' . $filename;
                        
                        // Créer le dossier s'il n'existe pas
                        if (!file_exists('uploads/avatars/')) {
                            mkdir('uploads/avatars/', 0755, true);
                        }
                        
                        // Redimensionner l'image
                        $result = resizeImage($_FILES['avatar']['tmp_name'], $uploadPath, 200, 200);
                        
                        if ($result) {
                            // Supprimer l'ancien avatar s'il existe
                            if ($user['avatar_url'] && file_exists($user['avatar_url'])) {
                                unlink($user['avatar_url']);
                            }
                            
                            // Mettre à jour la base de données
                            db()->execute(
                                "UPDATE users SET avatar_url = ?, updated_at = NOW() WHERE id = ?",
                                [$uploadPath, $user['id']]
                            );
                            
                            $success = true;
                            addFlash('success', 'Avatar mis à jour avec succès !');
                            
                            // Mettre à jour les données utilisateur
                            $user['avatar_url'] = $uploadPath;
                            
                        } else {
                            $errors['avatar'] = 'Erreur lors du traitement de l\'image.';
                        }
                    }
                } else {
                    $errors['avatar'] = 'Veuillez sélectionner un fichier valide.';
                }
                break;
                
            case 'delete_account':
                // Supprimer le compte
                $password = $_POST['delete_password'] ?? '';
                $confirm = $_POST['delete_confirm'] ?? '';
                
                if (!verifyPassword($password, $user['password_hash'])) {
                    $errors['delete_password'] = 'Mot de passe incorrect';
                } elseif ($confirm !== 'SUPPRIMER') {
                    $errors['delete_confirm'] = 'Veuillez taper "SUPPRIMER" pour confirmer';
                } else {
                    try {
                        // Marquer le compte comme supprimé (soft delete)
                        db()->execute(
                            "UPDATE users SET 
                             is_active = FALSE,
                             deleted_at = NOW(),
                             email = CONCAT(email, '_deleted_', ?),
                             username = CONCAT(username, '_deleted_', ?)
                             WHERE id = ?",
                            [time(), time(), $user['id']]
                        );
                        
                        // Supprimer toutes les sessions
                        db()->execute(
                            "DELETE FROM user_sessions WHERE user_id = ?",
                            [$user['id']]
                        );
                        
                        // Envoyer une notification
                        sendEmail($user['email'], 
                            'Suppression de votre compte',
                            "Bonjour {$user['username']},<br><br>Votre compte a été supprimé avec succès.<br><br>Nous sommes désolés de vous voir partir."
                        );
                        
                        // Déconnecter l'utilisateur
                        logout();
                        
                        addFlash('info', 'Votre compte a été supprimé avec succès.');
                        redirect('index.php');
                        
                    } catch (Exception $e) {
                        error_log("Account deletion error: " . $e->getMessage());
                        $errors['general'] = 'Erreur lors de la suppression du compte.';
                    }
                }
                break;
        }
    }
}

// Fonction pour redimensionner une image
function resizeImage($source, $destination, $width, $height) {
    $info = getimagesize($source);
    if (!$info) {
        return false;
    }
    
    $mime = $info['mime'];
    
    switch ($mime) {
        case 'image/jpeg':
            $image = imagecreatefromjpeg($source);
            break;
        case 'image/png':
            $image = imagecreatefrompng($source);
            break;
        case 'image/gif':
            $image = imagecreatefromgif($source);
            break;
        case 'image/webp':
            $image = imagecreatefromwebp($source);
            break;
        default:
            return false;
    }
    
    if (!$image) {
        return false;
    }
    
    $srcWidth = imagesx($image);
    $srcHeight = imagesy($image);
    
    // Calculer les dimensions pour garder le ratio
    $ratio = $srcWidth / $srcHeight;
    if ($width / $height > $ratio) {
        $width = $height * $ratio;
    } else {
        $height = $width / $ratio;
    }
    
    // Créer une nouvelle image
    $newImage = imagecreatetruecolor($width, $height);
    
    // Conserver la transparence pour PNG et GIF
    if ($mime == 'image/png' || $mime == 'image/gif') {
        imagealphablending($newImage, false);
        imagesavealpha($newImage, true);
        $transparent = imagecolorallocatealpha($newImage, 255, 255, 255, 127);
        imagefilledrectangle($newImage, 0, 0, $width, $height, $transparent);
    }
    
    // Redimensionner
    imagecopyresampled($newImage, $image, 0, 0, 0, 0, $width, $height, $srcWidth, $srcHeight);
    
    // Sauvegarder
    switch ($mime) {
        case 'image/jpeg':
            $result = imagejpeg($newImage, $destination, 90);
            break;
        case 'image/png':
            $result = imagepng($newImage, $destination, 9);
            break;
        case 'image/gif':
            $result = imagegif($newImage, $destination);
            break;
        case 'image/webp':
            $result = imagewebp($newImage, $destination, 90);
            break;
    }
    
    // Libérer la mémoire
    imagedestroy($image);
    imagedestroy($newImage);
    
    return $result ?? false;
}

// Inclure l'en-tête HTML
$pageTitle = 'Mon Profil';
include 'includes/header.php';
?>

<div class="container py-5">
    <div class="row">
        <!-- Sidebar -->
        <div class="col-lg-3 mb-4">
            <div class="card shadow-sm">
                <div class="card-body text-center">
                    <!-- Avatar -->
                    <div class="mb-4">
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
                        
                        <p class="mt-3 mb-1">
                            <strong><?php echo htmlspecialchars($user['first_name'] . ' ' . $user['last_name']); ?></strong>
                        </p>
                        <p class="text-muted mb-3">@<?php echo htmlspecialchars($user['username']); ?></p>
                        
                        <button type="button" 
                                class="btn btn-sm btn-outline-primary" 
                                data-bs-toggle="modal" 
                                data-bs-target="#avatarModal">
                            <i class="fas fa-camera me-1"></i>Changer la photo
                        </button>
                    </div>
                    
                    <!-- Navigation -->
                    <div class="list-group list-group-flush">
                        <a href="#personal" 
                           class="list-group-item list-group-item-action active" 
                           data-bs-toggle="tab">
                            <i class="fas fa-user me-2"></i>Informations personnelles
                        </a>
                        <a href="#security" 
                           class="list-group-item list-group-item-action" 
                           data-bs-toggle="tab">
                            <i class="fas fa-shield-alt me-2"></i>Sécurité
                        </a>
                        <a href="#activity" 
                           class="list-group-item list-group-item-action" 
                           data-bs-toggle="tab">
                            <i class="fas fa-chart-line me-2"></i>Activité
                        </a>
                        <a href="#danger" 
                           class="list-group-item list-group-item-action text-danger" 
                           data-bs-toggle="tab">
                            <i class="fas fa-exclamation-triangle me-2"></i>Zone de danger
                        </a>
                    </div>
                </div>
            </div>
            
            <!-- Statistiques -->
            <div class="card shadow-sm mt-3">
                <div class="card-header bg-light">
                    <h6 class="mb-0"><i class="fas fa-chart-bar me-2"></i>Statistiques</h6>
                </div>
                <div class="card-body">
                    <?php
                    // Calculer les statistiques
                    $stats = [
                        'account_age' => floor((time() - strtotime($user['created_at'])) / (60 * 60 * 24)),
                        'total_logins' => db()->count('user_sessions', 'user_id = ?', [$user['id']]),
                        'last_login' => $user['last_login'] ? 
                            date_diff(new DateTime($user['last_login']), new DateTime())->format('%a jours') : 
                            'Jamais',
                        'email_status' => $user['email_verified'] ? 'Vérifié' : 'Non vérifié'
                    ];
                    ?>
                    
                    <div class="d-flex justify-content-between mb-2">
                        <span>Âge du compte:</span>
                        <span class="fw-bold"><?php echo $stats['account_age']; ?> jours</span>
                    </div>
                    <div class="d-flex justify-content-between mb-2">
                        <span>Connexions totales:</span>
                        <span class="fw-bold"><?php echo $stats['total_logins']; ?></span>
                    </div>
                    <div class="d-flex justify-content-between mb-2">
                        <span>Dernière connexion:</span>
                        <span class="fw-bold"><?php echo $stats['last_login']; ?></span>
                    </div>
                    <div class="d-flex justify-content-between">
                        <span>Statut email:</span>
                        <span class="fw-bold <?php echo $user['email_verified'] ? 'text-success' : 'text-warning'; ?>">
                            <?php echo $stats['email_status']; ?>
                        </span>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Contenu principal -->
        <div class="col-lg-9">
            <!-- Messages flash -->
            <?php if ($success): ?>
                <div class="alert alert-success alert-dismissible fade show">
                    <i class="fas fa-check-circle me-2"></i>
                    Les modifications ont été enregistrées avec succès.
                    <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                </div>
            <?php endif; ?>
            
            <?php if (isset($errors['general'])): ?>
                <div class="alert alert-danger alert-dismissible fade show">
                    <i class="fas fa-exclamation-triangle me-2"></i>
                    <?php echo htmlspecialchars($errors['general']); ?>
                    <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                </div>
            <?php endif; ?>
            
            <!-- Onglets -->
            <div class="tab-content">
                <!-- Onglet Informations personnelles -->
                <div class="tab-pane fade show active" id="personal">
                    <div class="card shadow-sm">
                        <div class="card-header bg-primary text-white">
                            <h5 class="mb-0"><i class="fas fa-user-edit me-2"></i>Informations personnelles</h5>
                        </div>
                        <div class="card-body">
                            <form method="POST" action="">
                                <?php echo csrfField('profile'); ?>
                                <input type="hidden" name="action" value="update_profile">
                                
                                <div class="row">
                                    <div class="col-md-6 mb-3">
                                        <label for="first_name" class="form-label">Prénom *</label>
                                        <input type="text" 
                                               class="form-control <?php echo isset($errors['first_name']) ? 'is-invalid' : ''; ?>"
                                               id="first_name" 
                                               name="first_name"
                                               value="<?php echo htmlspecialchars($user['first_name']); ?>"
                                               required>
                                        <?php if (isset($errors['first_name'])): ?>
                                            <div class="invalid-feedback">
                                                <?php echo htmlspecialchars($errors['first_name']); ?>
                                            </div>
                                        <?php endif; ?>
                                    </div>
                                    
                                    <div class="col-md-6 mb-3">
                                        <label for="last_name" class="form-label">Nom *</label>
                                        <input type="text" 
                                               class="form-control <?php echo isset($errors['last_name']) ? 'is-invalid' : ''; ?>"
                                               id="last_name" 
                                               name="last_name"
                                               value="<?php echo htmlspecialchars($user['last_name']); ?>"
                                               required>
                                        <?php if (isset($errors['last_name'])): ?>
                                            <div class="invalid-feedback">
                                                <?php echo htmlspecialchars($errors['last_name']); ?>
                                            </div>
                                        <?php endif; ?>
                                    </div>
                                </div>
                                
                                <div class="row">
                                    <div class="col-md-6 mb-3">
                                        <label for="username" class="form-label">Nom d'utilisateur</label>
                                        <input type="text" 
                                               class="form-control bg-light"
                                               id="username" 
                                               value="<?php echo htmlspecialchars($user['username']); ?>"
                                               disabled>
                                        <small class="form-text text-muted">Le nom d'utilisateur ne peut pas être modifié.</small>
                                    </div>
                                    
                                    <div class="col-md-6 mb-3">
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
                                                <i class="fas fa-edit"></i>
                                            </button>
                                        </div>
                                        <?php if (!$user['email_verified']): ?>
                                            <div class="mt-2">
                                                <span class="badge bg-warning">
                                                    <i class="fas fa-exclamation-circle me-1"></i>Email non vérifié
                                                </span>
                                                <a href="verify-email.php" class="small ms-2">Vérifier maintenant</a>
                                            </div>
                                        <?php endif; ?>
                                    </div>
                                </div>
                                
                                <div class="row">
                                    <div class="col-md-6 mb-3">
                                        <label for="phone" class="form-label">Téléphone</label>
                                        <input type="tel" 
                                               class="form-control <?php echo isset($errors['phone']) ? 'is-invalid' : ''; ?>"
                                               id="phone" 
                                               name="phone"
                                               value="<?php echo htmlspecialchars($user['phone'] ?? ''); ?>"
                                               placeholder="+33 1 23 45 67 89">
                                        <?php if (isset($errors['phone'])): ?>
                                            <div class="invalid-feedback">
                                                <?php echo htmlspecialchars($errors['phone']); ?>
                                            </div>
                                        <?php endif; ?>
                                    </div>
                                    
                                    <div class="col-md-6 mb-3">
                                        <label for="location" class="form-label">Localisation</label>
                                        <input type="text" 
                                               class="form-control"
                                               id="location" 
                                               name="location"
                                               value="<?php echo htmlspecialchars($user['location'] ?? ''); ?>"
                                               placeholder="Paris, France">
                                    </div>
                                </div>
                                
                                <div class="mb-3">
                                    <label for="website" class="form-label">Site web</label>
                                    <input type="url" 
                                           class="form-control <?php echo isset($errors['website']) ? 'is-invalid' : ''; ?>"
                                           id="website" 
                                           name="website"
                                           value="<?php echo htmlspecialchars($user['website'] ?? ''); ?>"
                                           placeholder="https://example.com">
                                    <?php if (isset($errors['website'])): ?>
                                        <div class="invalid-feedback">
                                            <?php echo htmlspecialchars($errors['website']); ?>
                                        </div>
                                    <?php endif; ?>
                                </div>
                                
                                <div class="mb-3">
                                    <label for="bio" class="form-label">Biographie</label>
                                    <textarea class="form-control" 
                                              id="bio" 
                                              name="bio" 
                                              rows="4"
                                              placeholder="Parlez-nous un peu de vous..."><?php echo htmlspecialchars($user['bio'] ?? ''); ?></textarea>
                                    <small class="form-text text-muted">Maximum 500 caractères.</small>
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
                            <h5 class="mb-0"><i class="fas fa-shield-alt me-2"></i>Sécurité</h5>
                        </div>
                        <div class="card-body">
                            <!-- Changer le mot de passe -->
                            <div class="mb-5">
                                <h6 class="border-bottom pb-2 mb-3">
                                    <i class="fas fa-key me-2"></i>Changer le mot de passe
                                </h6>
                                
                                <form method="POST" action="" id="passwordForm">
                                    <?php echo csrfField('profile'); ?>
                                    <input type="hidden" name="action" value="change_password">
                                    
                                    <div class="row">
                                        <div class="col-md-6 mb-3">
                                            <label for="current_password" class="form-label">Mot de passe actuel *</label>
                                            <div class="input-group">
                                                <input type="password" 
                                                       class="form-control <?php echo isset($errors['current_password']) ? 'is-invalid' : ''; ?>"
                                                       id="current_password" 
                                                       name="current_password"
                                                       required>
                                                <button class="btn btn-outline-secondary" type="button" id="toggleCurrentPassword">
                                                    <i class="fas fa-eye"></i>
                                                </button>
                                            </div>
                                            <?php if (isset($errors['current_password'])): ?>
                                                <div class="invalid-feedback d-block">
                                                    <?php echo htmlspecialchars($errors['current_password']); ?>
                                                </div>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                    
                                    <div class="row">
                                        <div class="col-md-6 mb-3">
                                            <label for="new_password" class="form-label">Nouveau mot de passe *</label>
                                            <div class="input-group">
                                                <input type="password" 
                                                       class="form-control <?php echo isset($errors['new_password']) ? 'is-invalid' : ''; ?>"
                                                       id="new_password" 
                                                       name="new_password"
                                                       required
                                                       minlength="8">
                                                <button class="btn btn-outline-secondary" type="button" id="toggleNewPassword">
                                                    <i class="fas fa-eye"></i>
                                                </button>
                                            </div>
                                            <div class="progress mt-2" style="height: 5px;">
                                                <div id="passwordStrength" class="progress-bar" role="progressbar"></div>
                                            </div>
                                            <small id="passwordHelp" class="form-text text-muted"></small>
                                            <?php if (isset($errors['new_password'])): ?>
                                                <div class="invalid-feedback d-block">
                                                    <?php echo htmlspecialchars($errors['new_password']); ?>
                                                </div>
                                            <?php endif; ?>
                                        </div>
                                        
                                        <div class="col-md-6 mb-3">
                                            <label for="confirm_password" class="form-label">Confirmer le mot de passe *</label>
                                            <div class="input-group">
                                                <input type="password" 
                                                       class="form-control <?php echo isset($errors['confirm_password']) ? 'is-invalid' : ''; ?>"
                                                       id="confirm_password" 
                                                       name="confirm_password"
                                                       required
                                                       minlength="8">
                                                <button class="btn btn-outline-secondary" type="button" id="toggleConfirmPassword">
                                                    <i class="fas fa-eye"></i>
                                                </button>
                                            </div>
                                            <div id="passwordMatch" class="mt-1"></div>
                                            <?php if (isset($errors['confirm_password'])): ?>
                                                <div class="invalid-feedback d-block">
                                                    <?php echo htmlspecialchars($errors['confirm_password']); ?>
                                                </div>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                    
                                    <button type="submit" class="btn btn-warning">
                                        <i class="fas fa-sync-alt me-2"></i>Changer le mot de passe
                                    </button>
                                </form>
                            </div>
                            
                            <!-- Sessions actives -->
                            <div>
                                <h6 class="border-bottom pb-2 mb-3">
                                    <i class="fas fa-desktop me-2"></i>Sessions actives
                                </h6>
                                
                                <?php
                                $sessions = db()->fetchAll(
                                    "SELECT * FROM user_sessions 
                                     WHERE user_id = ? AND expires_at > NOW() 
                                     ORDER BY created_at DESC",
                                    [$user['id']]
                                );
                                ?>
                                
                                <div class="table-responsive">
                                    <table class="table table-sm">
                                        <thead>
                                            <tr>
                                                <th>Appareil</th>
                                                <th>IP</th>
                                                <th>Début</th>
                                                <th>Actions</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            <?php foreach ($sessions as $session): ?>
                                            <tr class="<?php echo $session['session_token'] === $_SESSION['user_token'] ? 'table-primary' : ''; ?>">
                                                <td>
                                                    <?php 
                                                    $device = 'Desktop';
                                                    $ua = strtolower($session['user_agent']);
                                                    
                                                    if (strpos($ua, 'mobile') !== false) {
                                                        $device = '<i class="fas fa-mobile-alt"></i> Mobile';
                                                    } elseif (strpos($ua, 'tablet') !== false) {
                                                        $device = '<i class="fas fa-tablet-alt"></i> Tablet';
                                                    } else {
                                                        $device = '<i class="fas fa-desktop"></i> Desktop';
                                                    }
                                                    echo $device;
                                                    ?>
                                                </td>
                                                <td><?php echo htmlspecialchars($session['ip_address']); ?></td>
                                                <td><?php echo date('d/m H:i', strtotime($session['created_at'])); ?></td>
                                                <td>
                                                    <?php if ($session['session_token'] !== $_SESSION['user_token']): ?>
                                                    <form method="POST" action="logout-session.php" style="display: inline;">
                                                        <input type="hidden" name="session_id" value="<?php echo $session['id']; ?>">
                                                        <button type="submit" class="btn btn-sm btn-outline-danger">
                                                            <i class="fas fa-times"></i>
                                                        </button>
                                                    </form>
                                                    <?php else: ?>
                                                    <span class="badge bg-primary">Actuelle</span>
                                                    <?php endif; ?>
                                                </td>
                                            </tr>
                                            <?php endforeach; ?>
                                        </tbody>
                                    </table>
                                </div>
                                
                                <div class="d-grid gap-2 d-md-block mt-2">
                                    <a href="logout.php?everywhere=1" class="btn btn-outline-danger btn-sm">
                                        <i class="fas fa-sign-out-alt me-1"></i>Déconnecter toutes les sessions
                                    </a>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
                
                <!-- Onglet Activité -->
                <div class="tab-pane fade" id="activity">
                    <div class="card shadow-sm">
                        <div class="card-header bg-info text-white">
                            <h5 class="mb-0"><i class="fas fa-chart-line me-2"></i>Activité récente</h5>
                        </div>
                        <div class="card-body">
                            <?php
                            // Récupérer l'activité récente
                            $activities = db()->fetchAll(
                                "SELECT * FROM (
                                    SELECT 'login' as type, attempted_at as date, ip_address, user_agent, 
                                           CASE WHEN success = 1 THEN 'Connexion réussie' ELSE 'Tentative échouée' END as description
                                    FROM login_attempts 
                                    WHERE email = ?
                                    
                                    UNION ALL
                                    
                                    SELECT 'session' as type, created_at as date, ip_address, user_agent, 
                                           'Nouvelle session' as description
                                    FROM user_sessions 
                                    WHERE user_id = ?
                                ) as activities 
                                ORDER BY date DESC 
                                LIMIT 20",
                                [$user['email'], $user['id']]
                            );
                            ?>
                            
                            <?php if (empty($activities)): ?>
                                <div class="text-center py-4">
                                    <i class="fas fa-history fa-3x text-muted mb-3"></i>
                                    <p class="text-muted">Aucune activité récente</p>
                                </div>
                            <?php else: ?>
                                <div class="timeline">
                                    <?php foreach ($activities as $activity): ?>
                                    <div class="timeline-item mb-3">
                                        <div class="row">
                                            <div class="col-auto text-center flex-column d-none d-sm-flex">
                                                <div class="row h-50">
                                                    <div class="col <?php echo $activity['type'] == 'login' ? 'border-end' : ''; ?>">&nbsp;</div>
                                                    <div class="col">&nbsp;</div>
                                                </div>
                                                <div>
                                                    <span class="badge rounded-circle bg-<?php echo $activity['type'] == 'login' ? 'success' : 'info'; ?> p-2">
                                                        <i class="fas fa-<?php echo $activity['type'] == 'login' ? 'sign-in-alt' : 'desktop'; ?>"></i>
                                                    </span>
                                                </div>
                                                <div class="row h-50">
                                                    <div class="col <?php echo $activity['type'] == 'login' ? 'border-end' : ''; ?>">&nbsp;</div>
                                                    <div class="col">&nbsp;</div>
                                                </div>
                                            </div>
                                            <div class="col py-2">
                                                <div class="card border">
                                                    <div class="card-body">
                                                        <div class="d-flex justify-content-between">
                                                            <h6 class="card-title mb-1">
                                                                <?php echo htmlspecialchars($activity['description']); ?>
                                                            </h6>
                                                            <small class="text-muted">
                                                                <?php echo date('d/m/Y H:i', strtotime($activity['date'])); ?>
                                                            </small>
                                                        </div>
                                                        <p class="card-text small text-muted mb-1">
                                                            <i class="fas fa-globe me-1"></i>
                                                            <?php echo htmlspecialchars($activity['ip_address']); ?>
                                                        </p>
                                                        <p class="card-text small text-muted mb-0">
                                                            <i class="fas fa-desktop me-1"></i>
                                                            <?php echo truncate($activity['user_agent'], 50); ?>
                                                        </p>
                                                    </div>
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                    <?php endforeach; ?>
                                </div>
                            <?php endif; ?>
                        </div>
                    </div>
                </div>
                
                <!-- Onglet Zone de danger -->
                <div class="tab-pane fade" id="danger">
                    <div class="card shadow-sm border-danger">
                        <div class="card-header bg-danger text-white">
                            <h5 class="mb-0"><i class="fas fa-exclamation-triangle me-2"></i>Zone de danger</h5>
                        </div>
                        <div class="card-body">
                            <!-- Suppression de compte -->
                            <div class="alert alert-danger">
                                <h6 class="alert-heading">
                                    <i class="fas fa-trash-alt me-2"></i>Supprimer mon compte
                                </h6>
                                <p class="mb-2">
                                    <strong>Attention !</strong> Cette action est irréversible. Toutes vos données seront supprimées :
                                </p>
                                <ul class="mb-3">
                                    <li>Votre profil et informations personnelles</li>
                                    <li>Votre historique de connexions</li>
                                    <li>Toutes vos sessions actives</li>
                                    <li>Votre avatar et fichiers uploadés</li>
                                </ul>
                                
                                <button type="button" 
                                        class="btn btn-danger" 
                                        data-bs-toggle="modal" 
                                        data-bs-target="#deleteModal">
                                    <i class="fas fa-trash-alt me-2"></i>Supprimer mon compte
                                </button>
                            </div>
                            
                            <!-- Export des données -->
                            <div class="alert alert-warning">
                                <h6 class="alert-heading">
                                    <i class="fas fa-download me-2"></i>Exporter mes données
                                </h6>
                                <p class="mb-3">
                                    Vous pouvez télécharger toutes les données que nous conservons sur vous au format JSON.
                                </p>
                                <form method="POST" action="export-data.php">
                                    <?php echo csrfField('profile'); ?>
                                    <button type="submit" class="btn btn-warning">
                                        <i class="fas fa-file-export me-2"></i>Exporter mes données
                                    </button>
                                </form>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Modal pour changer l'email -->
<div class="modal fade" id="emailModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h5 class="modal-title">Changer l'adresse email</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <form method="POST" action="">
                <?php echo csrfField('profile'); ?>
                <input type="hidden" name="action" value="update_email">
                
                <div class="modal-body">
                    <div class="mb-3">
                        <label for="new_email" class="form-label">Nouvelle adresse email *</label>
                        <input type="email" 
                               class="form-control <?php echo isset($errors['email']) ? 'is-invalid' : ''; ?>"
                               id="new_email" 
                               name="email"
                               value="<?php echo htmlspecialchars($user['email']); ?>"
                               required>
                        <?php if (isset($errors['email'])): ?>
                            <div class="invalid-feedback">
                                <?php echo htmlspecialchars($errors['email']); ?>
                            </div>
                        <?php endif; ?>
                    </div>
                    
                    <div class="mb-3">
                        <label for="email_password" class="form-label">Mot de passe actuel *</label>
                        <input type="password" 
                               class="form-control <?php echo isset($errors['password']) ? 'is-invalid' : ''; ?>"
                               id="email_password" 
                               name="password"
                               required>
                        <?php if (isset($errors['password'])): ?>
                            <div class="invalid-feedback">
                                <?php echo htmlspecialchars($errors['password']); ?>
                            </div>
                        <?php endif; ?>
                        <small class="form-text text-muted">
                            Pour des raisons de sécurité, vous devez confirmer votre mot de passe.
                        </small>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-primary">Changer l'email</button>
                </div>
            </form>
        </div>
    </div>
</div>

<!-- Modal pour changer l'avatar -->
<div class="modal fade" id="avatarModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h5 class="modal-title">Changer la photo de profil</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <form method="POST" action="" enctype="multipart/form-data">
                <?php echo csrfField('profile'); ?>
                <input type="hidden" name="action" value="upload_avatar">
                
                <div class="modal-body">
                    <div class="mb-3">
                        <label for="avatar_file" class="form-label">Sélectionner une image</label>
                        <input type="file" 
                               class="form-control <?php echo isset($errors['avatar']) ? 'is-invalid' : ''; ?>"
                               id="avatar_file" 
                               name="avatar"
                               accept="image/*">
                        <?php if (isset($errors['avatar'])): ?>
                            <div class="invalid-feedback">
                                <?php echo htmlspecialchars($errors['avatar']); ?>
                            </div>
                        <?php endif; ?>
                        <small class="form-text text-muted">
                            Formats acceptés: JPG, PNG, GIF, WebP. Taille max: 5MB.
                        </small>
                    </div>
                    
                    <div class="text-center">
                        <img id="avatarPreview" 
                             src="<?php echo $user['avatar_url'] ? htmlspecialchars($user['avatar_url']) : 'assets/images/default-avatar.png'; ?>" 
                             class="img-thumbnail rounded-circle" 
                             style="width: 150px; height: 150px; object-fit: cover;">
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

<!-- Modal pour supprimer le compte -->
<div class="modal fade" id="deleteModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header bg-danger text-white">
                <h5 class="modal-title">
                    <i class="fas fa-exclamation-triangle me-2"></i>Confirmer la suppression
                </h5>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <form method="POST" action="">
                <?php echo csrfField('profile'); ?>
                <input type="hidden" name="action" value="delete_account">
                
                <div class="modal-body">
                    <div class="alert alert-danger">
                        <h6 class="alert-heading">Cette action est irréversible !</h6>
                        <p class="mb-0">
                            Êtes-vous sûr de vouloir supprimer votre compte ? Toutes vos données seront perdues.
                        </p>
                    </div>
                    
                    <div class="mb-3">
                        <label for="delete_password" class="form-label">Mot de passe actuel *</label>
                        <input type="password" 
                               class="form-control <?php echo isset($errors['delete_password']) ? 'is-invalid' : ''; ?>"
                               id="delete_password" 
                               name="delete_password"
                               required>
                        <?php if (isset($errors['delete_password'])): ?>
                            <div class="invalid-feedback">
                                <?php echo htmlspecialchars($errors['delete_password']); ?>
                            </div>
                        <?php endif; ?>
                    </div>
                    
                    <div class="mb-3">
                        <label for="delete_confirm" class="form-label">
                            Tapez "SUPPRIMER" pour confirmer *
                        </label>
                        <input type="text" 
                               class="form-control <?php echo isset($errors['delete_confirm']) ? 'is-invalid' : ''; ?>"
                               id="delete_confirm" 
                               name="delete_confirm"
                               required
                               placeholder="SUPPRIMER">
                        <?php if (isset($errors['delete_confirm'])): ?>
                            <div class="invalid-feedback">
                                <?php echo htmlspecialchars($errors['delete_confirm']); ?>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-danger">
                        <i class="fas fa-trash-alt me-2"></i>Supprimer définitivement
                    </button>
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

// Prévisualisation de l'avatar
document.getElementById('avatar_file').addEventListener('change', function(e) {
    const file = e.target.files[0];
    if (file) {
        const reader = new FileReader();
        reader.onload = function(e) {
            document.getElementById('avatarPreview').src = e.target.result;
        };
        reader.readAsDataURL(file);
    }
});

// Afficher/masquer les mots de passe
function setupPasswordToggle(inputId, buttonId) {
    const input = document.getElementById(inputId);
    const button = document.getElementById(buttonId);
    
    if (input && button) {
        button.addEventListener('click', function() {
            const icon = this.querySelector('i');
            if (input.type === 'password') {
                input.type = 'text';
                icon.className = 'fas fa-eye-slash';
            } else {
                input.type = 'password';
                icon.className = 'fas fa-eye';
            }
        });
    }
}

setupPasswordToggle('current_password', 'toggleCurrentPassword');
setupPasswordToggle('new_password', 'toggleNewPassword');
setupPasswordToggle('confirm_password', 'toggleConfirmPassword');

// Validation du mot de passe en temps réel
document.getElementById('new_password').addEventListener('input', function() {
    const password = this.value;
    const strengthBar = document.getElementById('passwordStrength');
    const helpText = document.getElementById('passwordHelp');
    
    let strength = 0;
    let messages = [];
    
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
        alert('Les mots de passe ne correspondent pas !');
        return false;
    }
    
    if (newPass.length < 8) {
        e.preventDefault();
        alert('Le mot de passe doit contenir au moins 8 caractères.');
        return false;
    }
    
    return true;
});

// Limiter la biographie à 500 caractères
document.getElementById('bio').addEventListener('input', function() {
    const maxLength = 500;
    const currentLength = this.value.length;
    const counter = document.getElementById('bioCounter') || (function() {
        const counter = document.createElement('div');
        counter.id = 'bioCounter';
        counter.className = 'form-text text-end';
        this.parentNode.appendChild(counter);
        return counter;
    }.bind(this)());
    
    counter.textContent = `${currentLength}/${maxLength} caractères`;
    
    if (currentLength > maxLength) {
        this.value = this.value.substring(0, maxLength);
        counter.textContent = `${maxLength}/${maxLength} caractères (limite atteinte)`;
        counter.className = 'form-text text-end text-danger';
    } else if (currentLength > maxLength * 0.9) {
        counter.className = 'form-text text-end text-warning';
    } else {
        counter.className = 'form-text text-end text-muted';
    }
});

// Initialiser le compteur de biographie
document.getElementById('bio').dispatchEvent(new Event('input'));

// Empêcher la fermeture des modals en cas d'erreur
const modals = ['emailModal', 'avatarModal', 'deleteModal'];
modals.forEach(function(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
        modal.addEventListener('hidden.bs.modal', function() {
            // Effacer les erreurs
            const inputs = this.querySelectorAll('.is-invalid');
            inputs.forEach(function(input) {
                input.classList.remove('is-invalid');
            });
            
            // Réinitialiser les formulaires
            const forms = this.querySelectorAll('form');
            forms.forEach(function(form) {
                form.reset();
            });
        });
    }
});
</script>

<?php
// Inclure le pied de page
include 'includes/footer.php';
?>
