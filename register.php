<?php
// register.php
require_once 'includes/config.php';
require_once 'includes/functions.php';

// Vérifier si l'utilisateur est déjà connecté
if (isLoggedIn()) {
    redirect('dashboard.php');
}

// Initialiser les variables
$errors = [];
$success = false;
$formData = [
    'username' => '',
    'email' => '',
    'first_name' => '',
    'last_name' => ''
];

// Traitement du formulaire
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Récupérer et nettoyer les données
    $formData['username'] = sanitize($_POST['username'] ?? '');
    $formData['email'] = sanitize($_POST['email'] ?? '', 'email');
    $formData['first_name'] = sanitize($_POST['first_name'] ?? '');
    $formData['last_name'] = sanitize($_POST['last_name'] ?? '');
    $password = $_POST['password'] ?? '';
    $confirm_password = $_POST['confirm_password'] ?? '';
    $terms = isset($_POST['terms']);
    
    // Vérifier le token CSRF
    $csrfToken = $_POST['csrf_token'] ?? '';
    if (!validateCsrfToken($csrfToken, 'register')) {
        $errors['general'] = 'Erreur de sécurité. Veuillez réessayer.';
    }
    
    // Validation du nom d'utilisateur
    if (empty($formData['username'])) {
        $errors['username'] = 'Le nom d\'utilisateur est requis.';
    } else {
        $usernameErrors = validateUsername($formData['username']);
        if (!empty($usernameErrors)) {
            $errors['username'] = implode(' ', $usernameErrors);
        }
        
        // Vérifier si le nom d'utilisateur existe déjà
        if (db()->exists('users', 'username = ? AND is_active = TRUE', [$formData['username']])) {
            $errors['username'] = 'Ce nom d\'utilisateur est déjà pris.';
        }
    }
    
    // Validation de l'email
    if (empty($formData['email'])) {
        $errors['email'] = 'L\'adresse email est requise.';
    } elseif (!validateEmail($formData['email'])) {
        $errors['email'] = 'Adresse email invalide.';
    } else {
        // Vérifier si l'email existe déjà
        if (db()->exists('users', 'email = ? AND is_active = TRUE', [$formData['email']])) {
            $errors['email'] = 'Cette adresse email est déjà utilisée.';
        }
    }
    
    // Validation du mot de passe
    if (empty($password)) {
        $errors['password'] = 'Le mot de passe est requis.';
    } else {
        $passwordStrength = passwordStrength($password);
        if ($passwordStrength['strength'] === 'weak') {
            $errors['password'] = $passwordStrength['message'];
        }
        
        if ($password !== $confirm_password) {
            $errors['confirm_password'] = 'Les mots de passe ne correspondent pas.';
        }
    }
    
    // Validation des conditions d'utilisation
    if (!$terms) {
        $errors['terms'] = 'Vous devez accepter les conditions d\'utilisation.';
    }
    
    // Si aucune erreur, créer l'utilisateur
    if (empty($errors)) {
        try {
            db()->beginTransaction();
            
            // Générer un token de vérification
            $verificationToken = generateSecureToken();
            $verificationExpires = dateAdd(24, 'HOUR');
            
            // Insérer l'utilisateur
            $userId = db()->insert('users', [
                'username' => $formData['username'],
                'email' => $formData['email'],
                'password_hash' => hashPassword($password),
                'first_name' => $formData['first_name'],
                'last_name' => $formData['last_name'],
                'provider' => 'local',
                'verification_token' => $verificationToken,
                'verification_expires' => $verificationExpires,
                'is_active' => true,
                'email_verified' => false,
                'created_at' => now()
            ]);
            
            // Créer un dossier utilisateur pour les uploads
            $userDir = 'uploads/users/' . $userId;
            if (!file_exists($userDir)) {
                mkdir($userDir, 0755, true);
            }
            
            // Envoyer l'email de vérification
            if (sendVerificationEmail($formData['email'], $verificationToken)) {
                db()->commit();
                $success = true;
                addFlash('success', 'Inscription réussie ! Un email de vérification a été envoyé.');
                
                // Connecter automatiquement l'utilisateur
                $sessionToken = createUserSession($userId);
                $_SESSION['user_id'] = $userId;
                $_SESSION['user_token'] = $sessionToken;
                $_SESSION['username'] = $formData['username'];
                $_SESSION['email'] = $formData['email'];
                
                // Rediriger vers le tableau de bord
                redirect('dashboard.php?welcome=1');
            } else {
                db()->rollback();
                $errors['general'] = 'Erreur lors de l\'envoi de l\'email de vérification.';
            }
            
        } catch (Exception $e) {
            db()->rollback();
            error_log("Registration error: " . $e->getMessage());
            $errors['general'] = 'Une erreur est survenue lors de l\'inscription. Veuillez réessayer.';
        }
    }
}

// Inclure l'en-tête HTML
include 'includes/header.php';
?>

<div class="container py-5">
    <div class="row justify-content-center">
        <div class="col-md-8 col-lg-6">
            <div class="card shadow">
                <div class="card-header bg-primary text-white">
                    <h3 class="mb-0"><i class="fas fa-user-plus me-2"></i>Créer un compte</h3>
                </div>
                <div class="card-body p-4">
                    
                    <?php if ($success): ?>
                        <div class="alert alert-success">
                            <i class="fas fa-check-circle me-2"></i>
                            Compte créé avec succès ! Redirection en cours...
                        </div>
                    <?php endif; ?>
                    
                    <?php if (isset($errors['general'])): ?>
                        <div class="alert alert-danger">
                            <i class="fas fa-exclamation-triangle me-2"></i>
                            <?php echo htmlspecialchars($errors['general']); ?>
                        </div>
                    <?php endif; ?>
                    
                    <form method="POST" action="" id="registerForm" novalidate>
                        <?php echo csrfField('register'); ?>
                        
                        <div class="row">
                            <div class="col-md-6 mb-3">
                                <label for="first_name" class="form-label">Prénom</label>
                                <input type="text" 
                                       class="form-control <?php echo isset($errors['first_name']) ? 'is-invalid' : ''; ?>"
                                       id="first_name" 
                                       name="first_name"
                                       value="<?php echo htmlspecialchars($formData['first_name']); ?>"
                                       required>
                                <?php if (isset($errors['first_name'])): ?>
                                    <div class="invalid-feedback">
                                        <?php echo htmlspecialchars($errors['first_name']); ?>
                                    </div>
                                <?php endif; ?>
                            </div>
                            
                            <div class="col-md-6 mb-3">
                                <label for="last_name" class="form-label">Nom</label>
                                <input type="text" 
                                       class="form-control <?php echo isset($errors['last_name']) ? 'is-invalid' : ''; ?>"
                                       id="last_name" 
                                       name="last_name"
                                       value="<?php echo htmlspecialchars($formData['last_name']); ?>"
                                       required>
                                <?php if (isset($errors['last_name'])): ?>
                                    <div class="invalid-feedback">
                                        <?php echo htmlspecialchars($errors['last_name']); ?>
                                    </div>
                                <?php endif; ?>
                            </div>
                        </div>
                        
                        <div class="mb-3">
                            <label for="username" class="form-label">Nom d'utilisateur *</label>
                            <div class="input-group">
                                <span class="input-group-text"><i class="fas fa-user"></i></span>
                                <input type="text" 
                                       class="form-control <?php echo isset($errors['username']) ? 'is-invalid' : ''; ?>"
                                       id="username" 
                                       name="username"
                                       value="<?php echo htmlspecialchars($formData['username']); ?>"
                                       required
                                       pattern="[a-zA-Z0-9_\-\.]{3,50}"
                                       title="3 à 50 caractères (lettres, chiffres, tirets, underscores)">
                            </div>
                            <small class="form-text text-muted">3 à 50 caractères (lettres, chiffres, tirets, underscores)</small>
                            <?php if (isset($errors['username'])): ?>
                                <div class="invalid-feedback d-block">
                                    <?php echo htmlspecialchars($errors['username']); ?>
                                </div>
                            <?php endif; ?>
                        </div>
                        
                        <div class="mb-3">
                            <label for="email" class="form-label">Adresse email *</label>
                            <div class="input-group">
                                <span class="input-group-text"><i class="fas fa-envelope"></i></span>
                                <input type="email" 
                                       class="form-control <?php echo isset($errors['email']) ? 'is-invalid' : ''; ?>"
                                       id="email" 
                                       name="email"
                                       value="<?php echo htmlspecialchars($formData['email']); ?>"
                                       required>
                            </div>
                            <?php if (isset($errors['email'])): ?>
                                <div class="invalid-feedback d-block">
                                    <?php echo htmlspecialchars($errors['email']); ?>
                                </div>
                            <?php endif; ?>
                        </div>
                        
                        <div class="row">
                            <div class="col-md-6 mb-3">
                                <label for="password" class="form-label">Mot de passe *</label>
                                <div class="input-group">
                                    <span class="input-group-text"><i class="fas fa-lock"></i></span>
                                    <input type="password" 
                                           class="form-control <?php echo isset($errors['password']) ? 'is-invalid' : ''; ?>"
                                           id="password" 
                                           name="password"
                                           required
                                           minlength="8">
                                    <button class="btn btn-outline-secondary" type="button" id="togglePassword">
                                        <i class="fas fa-eye"></i>
                                    </button>
                                </div>
                                <div class="progress mt-2" style="height: 5px;">
                                    <div id="passwordStrength" class="progress-bar" role="progressbar"></div>
                                </div>
                                <small id="passwordHelp" class="form-text text-muted"></small>
                                <?php if (isset($errors['password'])): ?>
                                    <div class="invalid-feedback d-block">
                                        <?php echo htmlspecialchars($errors['password']); ?>
                                    </div>
                                <?php endif; ?>
                            </div>
                            
                            <div class="col-md-6 mb-3">
                                <label for="confirm_password" class="form-label">Confirmer le mot de passe *</label>
                                <div class="input-group">
                                    <span class="input-group-text"><i class="fas fa-lock"></i></span>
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
                        
                        <div class="mb-3 form-check">
                            <input type="checkbox" 
                                   class="form-check-input <?php echo isset($errors['terms']) ? 'is-invalid' : ''; ?>"
                                   id="terms" 
                                   name="terms"
                                   required>
                            <label class="form-check-label" for="terms">
                                J'accepte les <a href="terms.php" target="_blank">conditions d'utilisation</a> et la <a href="privacy.php" target="_blank">politique de confidentialité</a>
                            </label>
                            <?php if (isset($errors['terms'])): ?>
                                <div class="invalid-feedback d-block">
                                    <?php echo htmlspecialchars($errors['terms']); ?>
                                </div>
                            <?php endif; ?>
                        </div>
                        
                        <div class="d-grid gap-2">
                            <button type="submit" class="btn btn-primary btn-lg">
                                <i class="fas fa-user-plus me-2"></i>S'inscrire
                            </button>
                        </div>
                    </form>
                    
                    <div class="text-center mt-4">
                        <div class="separator">Ou s'inscrire avec</div>
                        
                        <div class="d-flex flex-column gap-2 mt-3">
                            <?php 
                            // Afficher les boutons OAuth si configurés
                            if (oauth()->isProviderEnabled('google')) {
                                echo oauth()->getProviderButton('google');
                            }
                            if (oauth()->isProviderEnabled('facebook')) {
                                echo oauth()->getProviderButton('facebook');
                            }
                            if (oauth()->isProviderEnabled('microsoft')) {
                                echo oauth()->getProviderButton('microsoft');
                            }
                            ?>
                        </div>
                    </div>
                    
                    <hr class="my-4">
                    
                    <div class="text-center">
                        <p class="mb-0">
                            Déjà un compte ? 
                            <a href="login.php" class="fw-bold text-decoration-none">Se connecter</a>
                        </p>
                    </div>
                </div>
                <div class="card-footer text-center bg-light">
                    <small class="text-muted">
                        En vous inscrivant, vous acceptez notre politique de traitement des données.
                    </small>
                </div>
            </div>
        </div>
    </div>
</div>

<script>
// Validation en temps réel du mot de passe
document.getElementById('password').addEventListener('input', function() {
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
    const password = document.getElementById('password').value;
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

// Afficher/masquer le mot de passe
document.getElementById('togglePassword').addEventListener('click', function() {
    const passwordInput = document.getElementById('password');
    const icon = this.querySelector('i');
    
    if (passwordInput.type === 'password') {
        passwordInput.type = 'text';
        icon.className = 'fas fa-eye-slash';
    } else {
        passwordInput.type = 'password';
        icon.className = 'fas fa-eye';
    }
});

// Afficher/masquer la confirmation du mot de passe
document.getElementById('toggleConfirmPassword').addEventListener('click', function() {
    const confirmInput = document.getElementById('confirm_password');
    const icon = this.querySelector('i');
    
    if (confirmInput.type === 'password') {
        confirmInput.type = 'text';
        icon.className = 'fas fa-eye-slash';
    } else {
        confirmInput.type = 'password';
        icon.className = 'fas fa-eye';
    }
});

// Validation du formulaire
document.getElementById('registerForm').addEventListener('submit', function(e) {
    const password = document.getElementById('password').value;
    const confirm = document.getElementById('confirm_password').value;
    
    if (password !== confirm) {
        e.preventDefault();
        alert('Les mots de passe ne correspondent pas !');
        return false;
    }
    
    if (!document.getElementById('terms').checked) {
        e.preventDefault();
        alert('Vous devez accepter les conditions d\'utilisation.');
        return false;
    }
    
    return true;
});
</script>

<?php
// Inclure le pied de page
include 'includes/footer.php';
?>
