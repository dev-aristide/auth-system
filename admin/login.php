<?php
// admin/login.php
require_once '../includes/config.php';
require_once '../includes/functions.php';

// Si l'utilisateur est déjà connecté en tant qu'admin, rediriger vers le tableau de bord admin
if (isLoggedIn()) {
    $user = getUser();
    if ($user && $user['role'] === 'admin') {
        redirect('dashboard.php');
    }
}

// Initialiser les variables
$errors = [];
$formData = ['email' => ''];

// Traitement du formulaire
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $formData['email'] = sanitize($_POST['email'] ?? '', 'email');
    $password = $_POST['password'] ?? '';
    
    // Vérifier le token CSRF
    $csrfToken = $_POST['csrf_token'] ?? '';
    if (!validateCsrfToken($csrfToken, 'admin_login')) {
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
            // Chercher l'utilisateur avec rôle admin
            $sql = "SELECT * FROM users 
                    WHERE (email = ? OR username = ?) 
                    AND role = 'admin'
                    AND is_active = TRUE";
            
            $user = db()->fetch($sql, [$formData['email'], $formData['email']]);
            
            if ($user && verifyPassword($password, $user['password_hash'])) {
                // Vérifier si l'email est vérifié
                if (!$user['email_verified']) {
                    $errors['general'] = 'Veuillez vérifier votre adresse email avant de vous connecter.';
                } else {
                    // Créer une nouvelle session
                    $sessionToken = createUserSession($user['id']);
                    
                    // Mettre à jour la dernière connexion
                    db()->execute(
                        "UPDATE users SET last_login = NOW() WHERE id = ?",
                        [$user['id']]
                    );
                    
                    // Journaliser la connexion admin
                    logAdminActivity($user['id'], 'admin_login', 'Connexion au panel administrateur');
                    
                    // Enregistrer la tentative réussie
                    recordLoginAttempt($formData['email'], true);
                    
                    // Définir les variables de session
                    $_SESSION['user_id'] = $user['id'];
                    $_SESSION['user_token'] = $sessionToken;
                    $_SESSION['username'] = $user['username'];
                    $_SESSION['email'] = $user['email'];
                    $_SESSION['role'] = $user['role'];
                    
                    // Rediriger vers le tableau de bord admin
                    addFlash('success', 'Connexion administrateur réussie !');
                    redirect('dashboard.php');
                }
            } else {
                // Échec de connexion
                recordLoginAttempt($formData['email'], false);
                
                // Ne pas révéler si l'email existe ou non
                $errors['general'] = 'Identifiants incorrects ou non autorisés.';
                
                // Vérifier le nombre de tentatives
                if (isBruteforce($formData['email'])) {
                    $errors['general'] = 'Trop de tentatives de connexion. Veuillez réessayer dans 15 minutes.';
                }
            }
            
        } catch (Exception $e) {
            error_log("Admin login error: " . $e->getMessage());
            $errors['general'] = 'Une erreur est survenue. Veuillez réessayer.';
        }
    }
}

// Inclure l'en-tête HTML
$pageTitle = 'Connexion Administrateur';
include '../includes/header.php';
?>

<div class="container py-5">
    <div class="row justify-content-center">
        <div class="col-md-6 col-lg-5">
            <div class="card shadow-lg border-danger">
                <div class="card-header bg-danger text-white">
                    <h3 class="mb-0"><i class="fas fa-user-shield me-2"></i>Panel Administrateur</h3>
                    <small class="opacity-75">Accès restreint au personnel autorisé</small>
                </div>
                <div class="card-body p-4">
                    
                    <div class="text-center mb-4">
                        <i class="fas fa-shield-alt fa-3x text-danger mb-3"></i>
                        <h4>Connexion Administrateur</h4>
                        <p class="text-muted">Veuillez vous connecter avec vos identifiants administrateur</p>
                    </div>
                    
                    <?php if (isset($errors['general'])): ?>
                        <div class="alert alert-danger alert-dismissible fade show">
                            <i class="fas fa-exclamation-triangle me-2"></i>
                            <?php echo htmlspecialchars($errors['general']); ?>
                            <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                        </div>
                    <?php endif; ?>
                    
                    <?php if (isset($_GET['expired'])): ?>
                        <div class="alert alert-warning">
                            <i class="fas fa-clock me-2"></i>
                            Votre session a expiré. Veuillez vous reconnecter.
                        </div>
                    <?php endif; ?>
                    
                    <form method="POST" action="" id="adminLoginForm">
                        <?php echo csrfField('admin_login'); ?>
                        
                        <div class="mb-3">
                            <label for="email" class="form-label">Email administrateur</label>
                            <div class="input-group">
                                <span class="input-group-text"><i class="fas fa-envelope"></i></span>
                                <input type="email" 
                                       class="form-control <?php echo isset($errors['email']) ? 'is-invalid' : ''; ?>"
                                       id="email" 
                                       name="email"
                                       value="<?php echo htmlspecialchars($formData['email']); ?>"
                                       required
                                       autocomplete="username">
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
                                <span class="input-group-text"><i class="fas fa-key"></i></span>
                                <input type="password" 
                                       class="form-control <?php echo isset($errors['password']) ? 'is-invalid' : ''; ?>"
                                       id="password" 
                                       name="password"
                                       required
                                       autocomplete="current-password">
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
                        
                        <div class="d-grid gap-2">
                            <button type="submit" class="btn btn-danger btn-lg">
                                <i class="fas fa-sign-in-alt me-2"></i>Se connecter
                            </button>
                        </div>
                    </form>
                    
                    <hr class="my-4">
                    
                    <div class="text-center">
                        <p class="mb-2">
                            <a href="../login.php" class="text-decoration-none">
                                <i class="fas fa-arrow-left me-1"></i>Retour au site principal
                            </a>
                        </p>
                        <p class="mb-0 text-muted small">
                            <i class="fas fa-info-circle me-1"></i>
                            En cas de problème, contactez le super administrateur.
                        </p>
                    </div>
                </div>
                <div class="card-footer text-center bg-light">
                    <small class="text-muted">
                        <i class="fas fa-lock me-1"></i>
                        Toutes les connexions sont journalisées et surveillées.
                    </small>
                </div>
            </div>
            
            <!-- Informations de sécurité -->
            <div class="mt-3">
                <div class="alert alert-info">
                    <h6 class="alert-heading">
                        <i class="fas fa-shield-alt me-2"></i>Mesures de sécurité
                    </h6>
                    <ul class="mb-0 small">
                        <li>Double authentification recommandée</li>
                        <li>Journalisation complète des accès</li>
                        <li>Protection contre les attaques brute-force</li>
                        <li>Session automatique après 15 minutes d'inactivité</li>
                    </ul>
                </div>
            </div>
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

// Empêcher la soumission multiple
let formSubmitted = false;
document.getElementById('adminLoginForm').addEventListener('submit', function(e) {
    if (formSubmitted) {
        e.preventDefault();
        return false;
    }
    
    // Validation supplémentaire
    const email = document.getElementById('email').value;
    if (!email.includes('@')) {
        alert('Veuillez entrer une adresse email valide.');
        e.preventDefault();
        return false;
    }
    
    formSubmitted = true;
    return true;
});

// Détecter les tentatives de copier-coller dans le champ mot de passe
document.getElementById('password').addEventListener('paste', function(e) {
    console.warn('Tentative de collage détectée dans le champ mot de passe');
    // Vous pourriez vouloir journaliser cela pour la sécurité
});

// Empêcher l'inspection du mot de passe
document.addEventListener('contextmenu', function(e) {
    if (e.target.id === 'password') {
        e.preventDefault();
        return false;
    }
});

// Auto-redirection si tentative d'accès non autorisée
if (window.location.href.includes('admin') && !window.location.href.includes('login')) {
    // Vérifier si l'utilisateur a essayé d'accéder directement à une page admin
    const referrer = document.referrer;
    if (!referrer.includes('admin/login')) {
        console.log('Accès direct à une page admin détecté');
    }
}
</script>

<?php
// Fonction pour journaliser les activités admin
function logAdminActivity($userId, $action, $description) {
    $ip = $_SERVER['REMOTE_ADDR'];
    $userAgent = $_SERVER['HTTP_USER_AGENT'];
    
    $sql = "INSERT INTO activity_logs (user_id, action, description, ip_address, user_agent) 
            VALUES (?, ?, ?, ?, ?)";
    
    try {
        db()->execute($sql, [$userId, $action, $description, $ip, $userAgent]);
    } catch (Exception $e) {
        error_log("Failed to log admin activity: " . $e->getMessage());
    }
}

// Inclure le pied de page
include '../includes/footer.php';
?>
