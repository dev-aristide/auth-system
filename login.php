<?php
// login.php
require_once 'includes/config.php';
require_once 'includes/functions.php';

// Vérifier si l'utilisateur est déjà connecté
if (isLoggedIn()) {
    redirect('dashboard.php');
}

// Vérifier si le compte est verrouillé pour brute force
$ip = $_SERVER['REMOTE_ADDR'];
$sql = "SELECT COUNT(*) as attempts FROM login_attempts 
        WHERE ip_address = ? AND success = 0 
        AND attempted_at > DATE_SUB(NOW(), INTERVAL 15 MINUTE)";
$attempts = db()->fetchColumn($sql, [$ip]);

$maxAttempts = $_ENV['LOGIN_ATTEMPTS'] ?? 5;
$isLocked = $attempts >= $maxAttempts;

// Initialiser les variables
$errors = [];
$formData = ['email' => ''];

// Traitement du formulaire
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !$isLocked) {
    // Récupérer et nettoyer les données
    $formData['email'] = sanitize($_POST['email'] ?? '', 'email');
    $password = $_POST['password'] ?? '';
    $remember = isset($_POST['remember']);
    
    // Vérifier le token CSRF
    $csrfToken = $_POST['csrf_token'] ?? '';
    if (!validateCsrfToken($csrfToken, 'login')) {
        $errors['general'] = 'Erreur de sécurité. Veuillez réessayer.';
    }
    
    // Validation
    if (empty($formData['email'])) {
        $errors['email'] = 'L\'adresse email est requise.';
    } elseif (!validateEmail($formData['email'])) {
        $errors['email'] = 'Adresse email invalide.';
    }
    
    if (empty($password)) {
        $errors['password'] = 'Le mot de passe est requis.';
    }
    
    // Tentative de connexion
    if (empty($errors)) {
        try {
            // Chercher l'utilisateur
            $sql = "SELECT * FROM users 
                    WHERE (email = ? OR username = ?) 
                    AND is_active = TRUE 
                    AND provider = 'local'";
            $user = db()->fetch($sql, [$formData['email'], $formData['email']]);
            
            if ($user && verifyPassword($password, $user['password_hash'])) {
                // Vérifier si l'email est vérifié
                if (!$user['email_verified']) {
                    addFlash('warning', 'Veuillez vérifier votre adresse email avant de vous connecter.');
                    redirect('verify-email.php');
                }
                
                // Créer une nouvelle session
                $sessionToken = createUserSession($user['id']);
                
                // Mettre à jour la dernière connexion
                db()->execute(
                    "UPDATE users SET last_login = NOW() WHERE id = ?",
                    [$user['id']]
                );
                
                // Enregistrer la tentative réussie
                recordLoginAttempt($formData['email'], true);
                
                // Définir les variables de session
                $_SESSION['user_id'] = $user['id'];
                $_SESSION['user_token'] = $sessionToken;
                $_SESSION['username'] = $user['username'];
                $_SESSION['email'] = $user['email'];
                $_SESSION['role'] = $user['role'] ?? 'user';
                
                // Cookie "Se souvenir de moi"
                if ($remember) {
                    $rememberToken = generateToken(64);
                    $expires = time() + (86400 * 30); // 30 jours
                    
                    setcookie('remember_token', $rememberToken, $expires, '/', '', true, true);
                    
                    // Stocker dans la base de données
                    db()->execute(
                        "INSERT INTO remember_tokens (user_id, token, expires_at) VALUES (?, ?, ?)",
                        [$user['id'], $rememberToken, date('Y-m-d H:i:s', $expires)]
                    );
                }
                
                // Rediriger vers la page demandée ou le tableau de bord
                $redirect = $_SESSION['redirect_after_login'] ?? 'dashboard.php';
                unset($_SESSION['redirect_after_login']);
                
                addFlash('success', 'Connexion réussie ! Bienvenue ' . htmlspecialchars($user['username']) . ' !');
                redirect($redirect);
                
            } else {
                // Échec de connexion
                recordLoginAttempt($formData['email'], false);
                
                // Ne pas révéler si l'email existe ou non
                $errors['general'] = 'Identifiants incorrects.';
                
                // Vérifier le nombre de tentatives
                if (isBruteforce($formData['email'])) {
                    $errors['general'] = 'Trop de tentatives de connexion. Veuillez réessayer dans 15 minutes.';
                }
            }
            
        } catch (Exception $e) {
            error_log("Login error: " . $e->getMessage());
            $errors['general'] = 'Une erreur est survenue. Veuillez réessayer.';
        }
    }
}

// Inclure l'en-tête HTML
include 'includes/header.php';
?>

<div class="container py-5">
    <div class="row justify-content-center">
        <div class="col-md-6 col-lg-5">
            <div class="card shadow">
                <div class="card-header bg-primary text-white">
                    <h3 class="mb-0"><i class="fas fa-sign-in-alt me-2"></i>Connexion</h3>
                </div>
                <div class="card-body p-4">
                    
                    <?php if ($isLocked): ?>
                        <div class="alert alert-danger">
                            <i class="fas fa-lock me-2"></i>
                            Trop de tentatives de connexion. Veuillez réessayer dans 15 minutes.
                        </div>
                    <?php endif; ?>
                    
                    <?php if (isset($_GET['registered'])): ?>
                        <div class="alert alert-success">
                            <i class="fas fa-check-circle me-2"></i>
                            Inscription réussie ! Vous pouvez maintenant vous connecter.
                        </div>
                    <?php endif; ?>
                    
                    <?php if (isset($_GET['reset'])): ?>
                        <div class="alert alert-info">
                            <i class="fas fa-key me-2"></i>
                            Votre mot de passe a été réinitialisé. Vous pouvez maintenant vous connecter.
                        </div>
                    <?php endif; ?>
                    
                    <?php if (isset($errors['general'])): ?>
                        <div class="alert alert-danger">
                            <i class="fas fa-exclamation-triangle me-2"></i>
                            <?php echo htmlspecialchars($errors['general']); ?>
                        </div>
                    <?php endif; ?>
                    
                    <?php if (isset($_GET['expired'])): ?>
                        <div class="alert alert-warning">
                            <i class="fas fa-clock me-2"></i>
                            Votre session a expiré. Veuillez vous reconnecter.
                        </div>
                    <?php endif; ?>
                    
                    <form method="POST" action="" id="loginForm" <?php echo $isLocked ? 'onsubmit="return false;"' : ''; ?>>
                        <?php echo csrfField('login'); ?>
                        
                        <div class="mb-3">
                            <label for="email" class="form-label">Email ou nom d'utilisateur</label>
                            <div class="input-group">
                                <span class="input-group-text"><i class="fas fa-user"></i></span>
                                <input type="text" 
                                       class="form-control <?php echo isset($errors['email']) ? 'is-invalid' : ''; ?>"
                                       id="email" 
                                       name="email"
                                       value="<?php echo htmlspecialchars($formData['email']); ?>"
                                       required
                                       <?php echo $isLocked ? 'disabled' : ''; ?>>
                            </div>
                            <?php if (isset($errors['email'])): ?>
                                <div class="invalid-feedback d-block">
                                    <?php echo htmlspecialchars($errors['email']); ?>
                                </div>
                            <?php endif; ?>
                        </div>
                        
                        <div class="mb-3">
                            <label for="password" class="form-label">Mot de passe</label>
                            <div class="input-group">
                                <span class="input-group-text"><i class="fas fa-lock"></i></span>
                                <input type="password" 
                                       class="form-control <?php echo isset($errors['password']) ? 'is-invalid' : ''; ?>"
                                       id="password" 
                                       name="password"
                                       required
                                       <?php echo $isLocked ? 'disabled' : ''; ?>>
                                <button class="btn btn-outline-secondary" type="button" id="togglePassword">
                                    <i class="fas fa-eye"></i>
                                </button>
                            </div>
                            <?php if (isset($errors['password'])): ?>
                                <div class="invalid-feedback d-block">
                                    <?php echo htmlspecialchars($errors['password']); ?>
                                </div>
                            <?php endif; ?>
                        </div>
                        
                        <div class="mb-3 d-flex justify-content-between align-items-center">
                            <div class="form-check">
                                <input type="checkbox" 
                                       class="form-check-input" 
                                       id="remember" 
                                       name="remember"
                                       <?php echo $isLocked ? 'disabled' : ''; ?>>
                                <label class="form-check-label" for="remember">
                                    Se souvenir de moi
                                </label>
                            </div>
                            <div>
                                <a href="forgot-password.php" class="text-decoration-none">
                                    <i class="fas fa-question-circle me-1"></i>Mot de passe oublié ?
                                </a>
                            </div>
                        </div>
                        
                        <div class="d-grid gap-2">
                            <button type="submit" 
                                    class="btn btn-primary btn-lg"
                                    <?php echo $isLocked ? 'disabled' : ''; ?>>
                                <i class="fas fa-sign-in-alt me-2"></i>Se connecter
                            </button>
                        </div>
                    </form>
                    
                    <div class="text-center mt-4">
                        <div class="separator">Ou se connecter avec</div>
                        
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
                            Pas encore de compte ? 
                            <a href="register.php" class="fw-bold text-decoration-none">S'inscrire maintenant</a>
                        </p>
                    </div>
                </div>
                <div class="card-footer text-center bg-light">
                    <small class="text-muted">
                        En cas de difficultés, contactez <a href="mailto:support@example.com">support@example.com</a>
                    </small>
                </div>
            </div>
            
            <!-- Statistiques de sécurité (admin seulement) -->
            <?php if (DEBUG_MODE): ?>
            <div class="mt-3 p-3 border rounded bg-light">
                <small class="text-muted">
                    <i class="fas fa-shield-alt me-1"></i>
                    Sécurité : <?php echo $attempts; ?> tentatives échouées depuis cette IP (max: <?php echo $maxAttempts; ?>)
                </small>
            </div>
            <?php endif; ?>
        </div>
    </div>
</div>

<script>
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

// Focus automatique sur le champ email
document.getElementById('email').focus();

// Empêcher la soumission si verrouillé
document.getElementById('loginForm').addEventListener('submit', function(e) {
    const isLocked = <?php echo $isLocked ? 'true' : 'false'; ?>;
    
    if (isLocked) {
        e.preventDefault();
        alert('Trop de tentatives. Veuillez attendre 15 minutes.');
        return false;
    }
    
    return true;
});
</script>

<?php
// Inclure le pied de page
include 'includes/footer.php';
?>
