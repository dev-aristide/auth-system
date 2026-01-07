<?php
// admin/settings.php
require_once '../includes/config.php';
require_once '../includes/functions.php';

// Vérifier l'authentification et les permissions
requireLogin();

$user = getUser();
if (!$user || $user['role'] !== 'admin') {
    addFlash('error', 'Accès non autorisé.');
    redirect('../index.php');
}

// Catégories de paramètres
$categories = [
    'general' => ['icon' => 'fas fa-cog', 'name' => 'Général'],
    'security' => ['icon' => 'fas fa-shield-alt', 'name' => 'Sécurité'],
    'email' => ['icon' => 'fas fa-envelope', 'name' => 'Email'],
    'oauth' => ['icon' => 'fas fa-key', 'name' => 'OAuth'],
    'appearance' => ['icon' => 'fas fa-paint-brush', 'name' => 'Apparence'],
    'advanced' => ['icon' => 'fas fa-sliders-h', 'name' => 'Avancé']
];

// Récupérer tous les paramètres
$settings = [];
$settingsData = db()->fetchAll("SELECT * FROM settings ORDER BY category, `key`");

foreach ($settingsData as $setting) {
    $settings[$setting['category']][$setting['key']] = $setting;
}

// Traitement du formulaire
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrfToken = $_POST['csrf_token'] ?? '';
    
    if (!validateCsrfToken($csrfToken, 'admin_settings')) {
        addFlash('error', 'Erreur de sécurité. Veuillez réessayer.');
    } else {
        $action = $_POST['action'] ?? '';
        
        switch ($action) {
            case 'save_settings':
                // Sauvegarder tous les paramètres
                $updates = 0;
                
                foreach ($_POST as $key => $value) {
                    if (strpos($key, 'setting_') === 0) {
                        $settingKey = substr($key, 8);
                        $settingValue = is_array($value) ? json_encode($value) : sanitize($value);
                        
                        // Récupérer le type du paramètre
                        $settingType = db()->fetchColumn(
                            "SELECT type FROM settings WHERE `key` = ?",
                            [$settingKey]
                        );
                        
                        if ($settingType) {
                            // Convertir selon le type
                            switch ($settingType) {
                                case 'boolean':
                                    $settingValue = $value ? '1' : '0';
                                    break;
                                case 'integer':
                                    $settingValue = intval($value);
                                    break;
                                case 'json':
                                    $settingValue = json_encode($value);
                                    break;
                                case 'array':
                                    $settingValue = is_array($value) ? implode(',', $value) : $value;
                                    break;
                            }
                            
                            // Mettre à jour
                            db()->execute(
                                "UPDATE settings SET value = ?, updated_at = NOW() WHERE `key` = ?",
                                [$settingValue, $settingKey]
                            );
                            
                            $updates++;
                        }
                    }
                }
                
                // Journaliser l'action
                logAdminAction($user['id'], 'save_settings', 
                    "Modification de $updates paramètres");
                
                addFlash('success', "$updates paramètres mis à jour avec succès.");
                break;
                
            case 'add_setting':
                // Ajouter un nouveau paramètre
                $newKey = sanitize($_POST['new_key'] ?? '');
                $newValue = sanitize($_POST['new_value'] ?? '');
                $newType = sanitize($_POST['new_type'] ?? 'string');
                $newCategory = sanitize($_POST['new_category'] ?? 'general');
                $newDescription = sanitize($_POST['new_description'] ?? '');
                
                if (empty($newKey)) {
                    addFlash('error', 'La clé du paramètre est obligatoire.');
                } elseif (db()->exists('settings', '`key` = ?', [$newKey])) {
                    addFlash('error', 'Cette clé existe déjà.');
                } else {
                    db()->execute(
                        "INSERT INTO settings (`key`, value, type, category, description) 
                         VALUES (?, ?, ?, ?, ?)",
                        [$newKey, $newValue, $newType, $newCategory, $newDescription]
                    );
                    
                    // Journaliser l'action
                    logAdminAction($user['id'], 'add_setting', 
                        "Ajout du paramètre : $newKey");
                    
                    addFlash('success', 'Paramètre ajouté avec succès.');
                }
                break;
                
            case 'delete_setting':
                // Supprimer un paramètre
                $deleteKey = sanitize($_POST['delete_key'] ?? '');
                
                if (in_array($deleteKey, ['site_name', 'site_url', 'registration_enabled'])) {
                    addFlash('error', 'Ce paramètre système ne peut pas être supprimé.');
                } else {
                    db()->execute("DELETE FROM settings WHERE `key` = ?", [$deleteKey]);
                    
                    // Journaliser l'action
                    logAdminAction($user['id'], 'delete_setting', 
                        "Suppression du paramètre : $deleteKey");
                    
                    addFlash('success', 'Paramètre supprimé avec succès.');
                }
                break;
                
            case 'import_settings':
                // Importer des paramètres depuis un fichier
                if (isset($_FILES['import_file']) && $_FILES['import_file']['error'] === UPLOAD_ERR_OK) {
                    $content = file_get_contents($_FILES['import_file']['tmp_name']);
                    $importData = json_decode($content, true);
                    
                    if (json_last_error() === JSON_ERROR_NONE && is_array($importData)) {
                        $imported = 0;
                        $skipped = 0;
                        
                        foreach ($importData as $key => $value) {
                            if (db()->exists('settings', '`key` = ?', [$key])) {
                                // Mettre à jour
                                db()->execute(
                                    "UPDATE settings SET value = ?, updated_at = NOW() WHERE `key` = ?",
                                    [$value, $key]
                                );
                            } else {
                                // Insérer
                                db()->execute(
                                    "INSERT INTO settings (`key`, value, type) VALUES (?, ?, 'string')",
                                    [$key, $value]
                                );
                            }
                            $imported++;
                        }
                        
                        // Journaliser l'action
                        logAdminAction($user['id'], 'import_settings', 
                            "Importation de $imported paramètres");
                        
                        addFlash('success', "$imported paramètres importés avec succès.");
                    } else {
                        addFlash('error', 'Format de fichier invalide.');
                    }
                }
                break;
                
            case 'export_settings':
                // Exporter les paramètres
                header('Content-Type: application/json');
                header('Content-Disposition: attachment; filename="settings_' . date('Y-m-d') . '.json"');
                
                $allSettings = db()->fetchAll("SELECT `key`, value FROM settings ORDER BY `key`");
                $exportData = [];
                
                foreach ($allSettings as $setting) {
                    $exportData[$setting['key']] = $setting['value'];
                }
                
                echo json_encode($exportData, JSON_PRETTY_PRINT);
                exit;
                break;
                
            case 'reset_settings':
                // Réinitialiser les paramètres par défaut
                $confirm = sanitize($_POST['reset_confirm'] ?? '');
                
                if ($confirm === 'RÉINITIALISER') {
                    // Supprimer tous les paramètres personnalisés
                    db()->execute("DELETE FROM settings WHERE is_custom = 1");
                    
                    // Insérer les paramètres par défaut
                    $defaultSettings = [
                        ['site_name', 'Système d\'Authentification', 'string', 'general', 'Nom du site'],
                        ['site_url', 'http://localhost', 'string', 'general', 'URL du site'],
                        ['site_description', '', 'string', 'general', 'Description du site'],
                        ['site_keywords', '', 'string', 'general', 'Mots-clés du site'],
                        ['site_language', 'fr', 'string', 'general', 'Langue par défaut'],
                        ['timezone', 'Europe/Paris', 'string', 'general', 'Fuseau horaire'],
                        ['maintenance_mode', '0', 'boolean', 'general', 'Mode maintenance'],
                        ['maintenance_message', 'Site en maintenance.', 'string', 'general', 'Message de maintenance'],
                        ['registration_enabled', '1', 'boolean', 'security', 'Inscriptions autorisées'],
                        ['email_verification_required', '1', 'boolean', 'security', 'Vérification email requise'],
                        ['max_login_attempts', '5', 'integer', 'security', 'Tentatives de connexion max'],
                        ['login_lockout_time', '900', 'integer', 'security', 'Temps de verrouillage (secondes)'],
                        ['password_min_length', '8', 'integer', 'security', 'Longueur minimale mot de passe'],
                        ['password_require_uppercase', '1', 'boolean', 'security', 'Mot de passe majuscule requise'],
                        ['password_require_number', '1', 'boolean', 'security', 'Mot de passe chiffre requis'],
                        ['password_require_special', '1', 'boolean', 'security', 'Mot de passe caractère spécial requis'],
                        ['default_user_role', 'user', 'string', 'security', 'Rôle par défaut des nouveaux utilisateurs'],
                        ['session_lifetime', '1440', 'integer', 'security', 'Durée de session (minutes)'],
                        ['mail_host', 'smtp.gmail.com', 'string', 'email', 'Serveur SMTP'],
                        ['mail_port', '587', 'integer', 'email', 'Port SMTP'],
                        ['mail_username', '', 'string', 'email', 'Nom d\'utilisateur SMTP'],
                        ['mail_password', '', 'string', 'email', 'Mot de passe SMTP'],
                        ['mail_encryption', 'tls', 'string', 'email', 'Encryption SMTP'],
                        ['mail_from_address', 'noreply@example.com', 'string', 'email', 'Email expéditeur'],
                        ['mail_from_name', 'Système d\'Authentification', 'string', 'email', 'Nom expéditeur'],
                        ['oauth_google_enabled', '0', 'boolean', 'oauth', 'Google OAuth activé'],
                        ['oauth_facebook_enabled', '0', 'boolean', 'oauth', 'Facebook OAuth activé'],
                        ['oauth_microsoft_enabled', '0', 'boolean', 'oauth', 'Microsoft OAuth activé'],
                        ['theme', 'default', 'string', 'appearance', 'Thème du site'],
                        ['logo_url', '', 'string', 'appearance', 'URL du logo'],
                        ['favicon_url', '', 'string', 'appearance', 'URL du favicon'],
                        ['primary_color', '#0d6efd', 'string', 'appearance', 'Couleur primaire'],
                        ['secondary_color', '#6c757d', 'string', 'appearance', 'Couleur secondaire'],
                        ['debug_mode', '0', 'boolean', 'advanced', 'Mode débogage'],
                        ['log_level', 'error', 'string', 'advanced', 'Niveau de log'],
                        ['cache_enabled', '1', 'boolean', 'advanced', 'Cache activé'],
                        ['cache_ttl', '3600', 'integer', 'advanced', 'Durée de cache (secondes)'],
                        ['backup_enabled', '1', 'boolean', 'advanced', 'Sauvegarde automatique'],
                        ['backup_frequency', 'daily', 'string', 'advanced', 'Fréquence de sauvegarde']
                    ];
                    
                    foreach ($defaultSettings as $setting) {
                        if (!db()->exists('settings', '`key` = ?', [$setting[0]])) {
                            db()->execute(
                                "INSERT INTO settings (`key`, value, type, category, description, is_custom) 
                                 VALUES (?, ?, ?, ?, ?, 0)",
                                $setting
                            );
                        }
                    }
                    
                    // Journaliser l'action
                    logAdminAction($user['id'], 'reset_settings', 
                        "Réinitialisation des paramètres");
                    
                    addFlash('success', 'Paramètres réinitialisés avec succès.');
                } else {
                    addFlash('error', 'Vous devez taper "RÉINITIALISER" pour confirmer.');
                }
                break;
        }
    }
    
    // Recharger les paramètres
    $settingsData = db()->fetchAll("SELECT * FROM settings ORDER BY category, `key`");
    $settings = [];
    foreach ($settingsData as $setting) {
        $settings[$setting['category']][$setting['key']] = $setting;
    }
}

// Inclure l'en-tête HTML
$pageTitle = 'Paramètres du site';
include '../includes/header.php';
?>

<div class="container-fluid py-4">
    <!-- Titre -->
    <div class="row mb-4">
        <div class="col-12">
            <h1 class="h3 mb-0">
                <i class="fas fa-cogs me-2"></i>Paramètres du site
            </h1>
            <p class="text-muted mb-0">Configurez les paramètres de votre application.</p>
        </div>
    </div>
    
    <!-- Messages flash -->
    <?php echo displayFlashes(); ?>
    
    <div class="row">
        <!-- Navigation latérale -->
        <div class="col-lg-3 col-md-4 mb-4">
            <div class="card shadow-sm">
                <div class="card-header bg-light">
                    <h6 class="mb-0"><i class="fas fa-list me-2"></i>Catégories</h6>
                </div>
                <div class="list-group list-group-flush">
                    <?php foreach ($categories as $catId => $catInfo): ?>
                    <a href="#<?php echo $catId; ?>" 
                       class="list-group-item list-group-item-action d-flex align-items-center <?php echo $catId === 'general' ? 'active' : ''; ?>"
                       data-bs-toggle="tab">
                        <i class="<?php echo $catInfo['icon']; ?> me-3 fa-fw"></i>
                        <?php echo $catInfo['name']; ?>
                        <?php if (isset($settings[$catId])): ?>
                            <span class="badge bg-primary rounded-pill ms-auto">
                                <?php echo count($settings[$catId]); ?>
                            </span>
                        <?php endif; ?>
                    </a>
                    <?php endforeach; ?>
                </div>
                <div class="card-footer">
                    <div class="d-grid">
                        <button type="button" 
                                class="btn btn-primary" 
                                data-bs-toggle="modal" 
                                data-bs-target="#addSettingModal">
                            <i class="fas fa-plus me-2"></i>Ajouter un paramètre
                        </button>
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
                    $totalSettings = db()->count('settings');
                    $customSettings = db()->count('settings', 'is_custom = 1');
                    $systemSettings = $totalSettings - $customSettings;
                    ?>
                    <div class="d-flex justify-content-between mb-2">
                        <span>Total :</span>
                        <span class="fw-bold"><?php echo $totalSettings; ?></span>
                    </div>
                    <div class="d-flex justify-content-between mb-2">
                        <span>Système :</span>
                        <span class="fw-bold"><?php echo $systemSettings; ?></span>
                    </div>
                    <div class="d-flex justify-content-between">
                        <span>Personnalisés :</span>
                        <span class="fw-bold"><?php echo $customSettings; ?></span>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Contenu principal -->
        <div class="col-lg-9 col-md-8">
            <form method="POST" action="" id="settingsForm">
                <?php echo csrfField('admin_settings'); ?>
                <input type="hidden" name="action" value="save_settings">
                
                <div class="tab-content">
                    <?php foreach ($categories as $catId => $catInfo): ?>
                    <div class="tab-pane fade <?php echo $catId === 'general' ? 'show active' : ''; ?>" 
                         id="<?php echo $catId; ?>">
                        <div class="card shadow-sm">
                            <div class="card-header bg-light d-flex justify-content-between align-items-center">
                                <h6 class="mb-0">
                                    <i class="<?php echo $catInfo['icon']; ?> me-2"></i>
                                    <?php echo $catInfo['name']; ?>
                                </h6>
                                <div>
                                    <button type="button" 
                                            class="btn btn-sm btn-outline-secondary"
                                            onclick="expandAll('<?php echo $catId; ?>')">
                                        <i class="fas fa-expand me-1"></i>Tout développer
                                    </button>
                                </div>
                            </div>
                            <div class="card-body">
                                <?php if (isset($settings[$catId])): ?>
                                    <?php foreach ($settings[$catId] as $setting): ?>
                                    <div class="row mb-3 setting-row" data-category="<?php echo $catId; ?>">
                                        <div class="col-md-4">
                                            <label for="setting_<?php echo $setting['key']; ?>" 
                                                   class="form-label fw-bold">
                                                <?php echo htmlspecialchars($setting['key']); ?>
                                            </label>
                                            <?php if ($setting['description']): ?>
                                                <div class="form-text">
                                                    <?php echo htmlspecialchars($setting['description']); ?>
                                                </div>
                                            <?php endif; ?>
                                            <div class="small text-muted mt-1">
                                                <span class="badge bg-secondary"><?php echo $setting['type']; ?></span>
                                                <?php if ($setting['is_custom']): ?>
                                                    <span class="badge bg-info ms-1">Personnalisé</span>
                                                <?php endif; ?>
                                            </div>
                                        </div>
                                        <div class="col-md-8">
                                            <?php 
                                            $value = $setting['value'];
                                            $inputId = 'setting_' . $setting['key'];
                                            
                                            switch ($setting['type']) {
                                                case 'boolean':
                                                    $checked = $value == '1' || $value == 'true' || $value === true;
                                                    ?>
                                                    <div class="form-check form-switch">
                                                        <input type="checkbox" 
                                                               class="form-check-input" 
                                                               id="<?php echo $inputId; ?>" 
                                                               name="<?php echo $inputId; ?>"
                                                               <?php echo $checked ? 'checked' : ''; ?>
                                                               value="1">
                                                        <label class="form-check-label" for="<?php echo $inputId; ?>">
                                                            <?php echo $checked ? 'Activé' : 'Désactivé'; ?>
                                                        </label>
                                                    </div>
                                                    <?php
                                                    break;
                                                    
                                                case 'integer':
                                                    ?>
                                                    <input type="number" 
                                                           class="form-control" 
                                                           id="<?php echo $inputId; ?>" 
                                                           name="<?php echo $inputId; ?>"
                                                           value="<?php echo htmlspecialchars($value); ?>">
                                                    <?php
                                                    break;
                                                    
                                                case 'json':
                                                    ?>
                                                    <textarea class="form-control font-monospace" 
                                                              id="<?php echo $inputId; ?>" 
                                                              name="<?php echo $inputId; ?>"
                                                              rows="4"
                                                              placeholder="{}"><?php echo htmlspecialchars(is_string($value) ? $value : json_encode($value, JSON_PRETTY_PRINT)); ?></textarea>
                                                    <div class="mt-1">
                                                        <button type="button" 
                                                                class="btn btn-sm btn-outline-info"
                                                                onclick="formatJson('<?php echo $inputId; ?>')">
                                                            <i class="fas fa-code me-1"></i>Formater JSON
                                                        </button>
                                                        <button type="button" 
                                                                class="btn btn-sm btn-outline-warning"
                                                                onclick="validateJson('<?php echo $inputId; ?>')">
                                                            <i class="fas fa-check me-1"></i>Valider JSON
                                                        </button>
                                                    </div>
                                                    <?php
                                                    break;
                                                    
                                                case 'array':
                                                    $arrayValues = is_array($value) ? $value : explode(',', $value);
                                                    ?>
                                                    <div class="array-input">
                                                        <?php foreach ($arrayValues as $index => $arrayValue): ?>
                                                        <div class="input-group mb-2">
                                                            <input type="text" 
                                                                   class="form-control" 
                                                                   name="<?php echo $inputId; ?>[]"
                                                                   value="<?php echo htmlspecialchars(trim($arrayValue)); ?>">
                                                            <button type="button" 
                                                                    class="btn btn-outline-danger remove-array-item">
                                                                <i class="fas fa-times"></i>
                                                            </button>
                                                        </div>
                                                        <?php endforeach; ?>
                                                        <button type="button" 
                                                                class="btn btn-sm btn-outline-success add-array-item">
                                                            <i class="fas fa-plus me-1"></i>Ajouter un élément
                                                        </button>
                                                    </div>
                                                    <?php
                                                    break;
                                                    
                                                case 'select':
                                                    $options = json_decode($setting['options'] ?? '[]', true);
                                                    ?>
                                                    <select class="form-select" 
                                                            id="<?php echo $inputId; ?>" 
                                                            name="<?php echo $inputId; ?>">
                                                        <?php foreach ($options as $optionValue => $optionLabel): ?>
                                                        <option value="<?php echo htmlspecialchars($optionValue); ?>"
                                                                <?php echo $value == $optionValue ? 'selected' : ''; ?>>
                                                            <?php echo htmlspecialchars($optionLabel); ?>
                                                        </option>
                                                        <?php endforeach; ?>
                                                    </select>
                                                    <?php
                                                    break;
                                                    
                                                default: // string, text
                                                    if (strlen($value) > 100) {
                                                        ?>
                                                        <textarea class="form-control" 
                                                                  id="<?php echo $inputId; ?>" 
                                                                  name="<?php echo $inputId; ?>"
                                                                  rows="4"><?php echo htmlspecialchars($value); ?></textarea>
                                                        <?php
                                                    } else {
                                                        ?>
                                                        <input type="text" 
                                                               class="form-control" 
                                                               id="<?php echo $inputId; ?>" 
                                                               name="<?php echo $inputId; ?>"
                                                               value="<?php echo htmlspecialchars($value); ?>">
                                                        <?php
                                                    }
                                                    break;
                                            }
                                            ?>
                                            
                                            <?php if ($setting['is_custom']): ?>
                                            <div class="mt-2">
                                                <button type="button" 
                                                        class="btn btn-sm btn-outline-danger"
                                                        data-bs-toggle="modal" 
                                                        data-bs-target="#deleteSettingModal"
                                                        data-key="<?php echo htmlspecialchars($setting['key']); ?>">
                                                    <i class="fas fa-trash-alt me-1"></i>Supprimer
                                                </button>
                                            </div>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                    <hr class="my-3">
                                    <?php endforeach; ?>
                                <?php else: ?>
                                    <div class="text-center py-5">
                                        <i class="fas fa-cog fa-3x text-muted mb-3"></i>
                                        <p class="text-muted">Aucun paramètre dans cette catégorie.</p>
                                    </div>
                                <?php endif; ?>
                            </div>
                        </div>
                    </div>
                    <?php endforeach; ?>
                </div>
                
                <!-- Boutons d'action -->
                <div class="card shadow-sm mt-4">
                    <div class="card-body">
                        <div class="d-flex justify-content-between align-items-center">
                            <div>
                                <button type="submit" class="btn btn-primary">
                                    <i class="fas fa-save me-2"></i>Enregistrer tous les paramètres
                                </button>
                                <button type="button" 
                                        class="btn btn-outline-secondary"
                                        onclick="document.getElementById('settingsForm').reset()">
                                    <i class="fas fa-undo me-2"></i>Annuler les modifications
                                </button>
                            </div>
                            <div class="btn-group">
                                <button type="button" 
                                        class="btn btn-outline-success" 
                                        data-bs-toggle="modal" 
                                        data-bs-target="#exportModal">
                                    <i class="fas fa-file-export me-2"></i>Exporter
                                </button>
                                <button type="button" 
                                        class="btn btn-outline-info" 
                                        data-bs-toggle="modal" 
                                        data-bs-target="#importModal">
                                    <i class="fas fa-file-import me-2"></i>Importer
                                </button>
                                <button type="button" 
                                        class="btn btn-outline-warning" 
                                        data-bs-toggle="modal" 
                                        data-bs-target="#resetModal">
                                    <i class="fas fa-redo me-2"></i>Réinitialiser
                                </button>
                            </div>
                        </div>
                    </div>
                </div>
            </form>
        </div>
    </div>
</div>

<!-- Modal Ajouter un paramètre -->
<div class="modal fade" id="addSettingModal" tabindex="-1">
    <div class="modal-dialog modal-lg">
        <div class="modal-content">
            <form method="POST" action="">
                <?php echo csrfField('admin_settings'); ?>
                <input type="hidden" name="action" value="add_setting">
                
                <div class="modal-header">
                    <h5 class="modal-title">
                        <i class="fas fa-plus me-2"></i>Ajouter un paramètre
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <div class="row">
                        <div class="col-md-6 mb-3">
                            <label for="new_key" class="form-label">Clé *</label>
                            <input type="text" 
                                   class="form-control" 
                                   id="new_key" 
                                   name="new_key"
                                   required
                                   pattern="[a-z][a-z0-9_]*"
                                   title="Lettres minuscules, chiffres et underscores, doit commencer par une lettre">
                            <div class="form-text">Format : lettres minuscules, chiffres et underscores</div>
                        </div>
                        <div class="col-md-6 mb-3">
                            <label for="new_category" class="form-label">Catégorie *</label>
                            <select class="form-select" id="new_category" name="new_category" required>
                                <?php foreach ($categories as $catId => $catInfo): ?>
                                <option value="<?php echo $catId; ?>">
                                    <?php echo $catInfo['name']; ?>
                                </option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                    </div>
                    
                    <div class="row">
                        <div class="col-md-6 mb-3">
                            <label for="new_type" class="form-label">Type *</label>
                            <select class="form-select" id="new_type" name="new_type" required>
                                <option value="string">String</option>
                                <option value="integer">Integer</option>
                                <option value="boolean">Boolean</option>
                                <option value="json">JSON</option>
                                <option value="array">Array</option>
                                <option value="select">Select</option>
                            </select>
                        </div>
                        <div class="col-md-6 mb-3">
                            <label for="new_value" class="form-label">Valeur</label>
                            <input type="text" 
                                   class="form-control" 
                                   id="new_value" 
                                   name="new_value">
                        </div>
                    </div>
                    
                    <div class="mb-3">
                        <label for="new_description" class="form-label">Description</label>
                        <textarea class="form-control" 
                                  id="new_description" 
                                  name="new_description"
                                  rows="3"
                                  placeholder="Description du paramètre..."></textarea>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-primary">Ajouter</button>
                </div>
            </form>
        </div>
    </div>
</div>

<!-- Modal Supprimer un paramètre -->
<div class="modal fade" id="deleteSettingModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <form method="POST" action="">
                <?php echo csrfField('admin_settings'); ?>
                <input type="hidden" name="action" value="delete_setting">
                <input type="hidden" id="delete_key" name="delete_key" value="">
                
                <div class="modal-header bg-danger text-white">
                    <h5 class="modal-title">
                        <i class="fas fa-trash-alt me-2"></i>Supprimer un paramètre
                    </h5>
                    <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <div class="alert alert-danger">
                        <p><strong>Attention !</strong> Cette action est irréversible.</p>
                        <p>Vous êtes sur le point de supprimer le paramètre : <strong id="deleteSettingName"></strong></p>
                    </div>
                    <p class="mb-0">Êtes-vous sûr de vouloir supprimer ce paramètre ?</p>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-danger">Supprimer</button>
                </div>
            </form>
        </div>
    </div>
</div>

<!-- Modal Importer -->
<div class="modal fade" id="importModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <form method="POST" action="" enctype="multipart/form-data">
                <?php echo csrfField('admin_settings'); ?>
                <input type="hidden" name="action" value="import_settings">
                
                <div class="modal-header">
                    <h5 class="modal-title">
                        <i class="fas fa-file-import me-2"></i>Importer des paramètres
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <div class="mb-3">
                        <label for="import_file" class="form-label">Fichier JSON</label>
                        <input type="file" 
                               class="form-control" 
                               id="import_file" 
                               name="import_file"
                               accept=".json"
                               required>
                        <div class="form-text">
                            Format JSON attendu : {"clé1": "valeur1", "clé2": "valeur2"}
                        </div>
                    </div>
                    <div class="alert alert-warning">
                        <i class="fas fa-exclamation-triangle me-2"></i>
                        <strong>Attention :</strong> Les paramètres existants seront écrasés.
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-primary">Importer</button>
                </div>
            </form>
        </div>
    </div>
</div>

<!-- Modal Exporter -->
<div class="modal fade" id="exportModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <form method="POST" action="">
                <?php echo csrfField('admin_settings'); ?>
                <input type="hidden" name="action" value="export_settings">
                
                <div class="modal-header">
                    <h5 class="modal-title">
                        <i class="fas fa-file-export me-2"></i>Exporter les paramètres
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <div class="mb-3">
                        <label class="form-label">Format d'export</label>
                        <div class="form-check">
                            <input type="radio" class="form-check-input" name="export_format" value="json" checked>
                            <label class="form-check-label">JSON (recommandé)</label>
                        </div>
                        <div class="form-check">
                            <input type="radio" class="form-check-input" name="export_format" value="csv">
                            <label class="form-check-label">CSV (Excel)</label>
                        </div>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Inclure</label>
                        <div class="form-check">
                            <input type="checkbox" class="form-check-input" name="include_system" checked>
                            <label class="form-check-label">Paramètres système</label>
                        </div>
                        <div class="form-check">
                            <input type="checkbox" class="form-check-input" name="include_custom" checked>
                            <label class="form-check-label">Paramètres personnalisés</label>
                        </div>
                    </div>
                    <div class="alert alert-info">
                        <i class="fas fa-info-circle me-2"></i>
                        Le fichier sera téléchargé au format sélectionné.
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-success">Exporter</button>
                </div>
            </form>
        </div>
    </div>
</div>

<!-- Modal Réinitialiser -->
<div class="modal fade" id="resetModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <form method="POST" action="">
                <?php echo csrfField('admin_settings'); ?>
                <input type="hidden" name="action" value="reset_settings">
                
                <div class="modal-header bg-warning text-dark">
                    <h5 class="modal-title">
                        <i class="fas fa-exclamation-triangle me-2"></i>Réinitialiser les paramètres
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <div class="alert alert-danger">
                        <h6 class="alert-heading">Attention !</h6>
                        <p>Cette action va :</p>
                        <ul>
                            <li>Supprimer tous les paramètres personnalisés</li>
                            <li>Rétablir les paramètres système par défaut</li>
                            <li>Ne pas affecter les paramètres système modifiés</li>
                        </ul>
                        <p class="mb-0">Cette action est irréversible.</p>
                    </div>
                    
                    <div class="mb-3">
                        <label for="reset_confirm" class="form-label">
                            Tapez "RÉINITIALISER" pour confirmer *
                        </label>
                        <input type="text" 
                               class="form-control" 
                               id="reset_confirm" 
                               name="reset_confirm"
                               required
                               placeholder="RÉINITIALISER">
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Annuler</button>
                    <button type="submit" class="btn btn-warning">Réinitialiser</button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
// Gestion des onglets
document.addEventListener('DOMContentLoaded', function() {
    // Navigation latérale
    const tabLinks = document.querySelectorAll('.list-group-item[data-bs-toggle="tab"]');
    tabLinks.forEach(link => {
        link.addEventListener('click', function(e) {
            e.preventDefault();
            
            // Retirer la classe active de tous les liens
            tabLinks.forEach(l => l.classList.remove('active'));
            
            // Ajouter la classe active au lien cliqué
            this.classList.add('active');
            
            // Activer l'onglet correspondant
            const target = this.getAttribute('href');
            const tab = new bootstrap.Tab(this);
            tab.show();
        });
    });
    
    // Développer/réduire tous les paramètres
    window.expandAll = function(category) {
        const rows = document.querySelectorAll(`.setting-row[data-category="${category}"]`);
        let allExpanded = true;
        
        rows.forEach(row => {
            const textarea = row.querySelector('textarea');
            if (textarea && textarea.rows === 4) {
                allExpanded = false;
            }
        });
        
        rows.forEach(row => {
            const textarea = row.querySelector('textarea');
            if (textarea) {
                textarea.rows = allExpanded ? 4 : 8;
            }
        });
    };
    
    // Format JSON
    window.formatJson = function(inputId) {
        const textarea = document.getElementById(inputId);
        try {
            const json = JSON.parse(textarea.value);
            textarea.value = JSON.stringify(json, null, 2);
        } catch (e) {
            alert('JSON invalide : ' + e.message);
        }
    };
    
    // Valider JSON
    window.validateJson = function(inputId) {
        const textarea = document.getElementById(inputId);
        try {
            JSON.parse(textarea.value);
            alert('JSON valide !');
        } catch (e) {
            alert('JSON invalide : ' + e.message);
        }
    };
    
    // Gestion des tableaux
    document.addEventListener('click', function(e) {
        // Ajouter un élément au tableau
        if (e.target.classList.contains('add-array-item')) {
            e.preventDefault();
            const container = e.target.closest('.array-input');
            const inputName = container.querySelector('input').name;
            
            const div = document.createElement('div');
            div.className = 'input-group mb-2';
            div.innerHTML = `
                <input type="text" class="form-control" name="${inputName}[]" placeholder="Nouvel élément">
                <button type="button" class="btn btn-outline-danger remove-array-item">
                    <i class="fas fa-times"></i>
                </button>
            `;
            
            container.insertBefore(div, e.target);
        }
        
        // Supprimer un élément du tableau
        if (e.target.classList.contains('remove-array-item') || 
            e.target.closest('.remove-array-item')) {
            e.preventDefault();
            const button = e.target.classList.contains('remove-array-item') ? 
                          e.target : e.target.closest('.remove-array-item');
            button.closest('.input-group').remove();
        }
    });
    
    // Modal de suppression
    const deleteSettingModal = document.getElementById('deleteSettingModal');
    if (deleteSettingModal) {
        deleteSettingModal.addEventListener('show.bs.modal', function(event) {
            const button = event.relatedTarget;
            const settingKey = button.getAttribute('data-key');
            
            document.getElementById('delete_key').value = settingKey;
            document.getElementById('deleteSettingName').textContent = settingKey;
        });
    }
    
    // Auto-sauvegarde (toutes les 30 secondes)
    let saveTimer;
    const settingsForm = document.getElementById('settingsForm');
    
    if (settingsForm) {
        let formChanged = false;
        
        // Détecter les changements
        settingsForm.addEventListener('change', function() {
            formChanged = true;
            
            // Démarrer/redémarrer le timer
            clearTimeout(saveTimer);
            saveTimer = setTimeout(function() {
                if (formChanged) {
                    autoSaveSettings();
                }
            }, 30000); // 30 secondes
        });
        
        // Sauvegarde automatique
        window.autoSaveSettings = function() {
            if (!formChanged) return;
            
            const formData = new FormData(settingsForm);
            formData.append('action', 'save_settings');
            
            fetch('', {
                method: 'POST',
                body: formData
            })
            .then(response => response.text())
            .then(data => {
                formChanged = false;
                console.log('Paramètres sauvegardés automatiquement');
            })
            .catch(error => {
                console.error('Erreur sauvegarde automatique:', error);
            });
        };
        
        // Sauvegarder avant de quitter
        window.addEventListener('beforeunload', function(e) {
            if (formChanged) {
                e.preventDefault();
                e.returnValue = 'Vous avez des modifications non sauvegardées. Voulez-vous vraiment quitter ?';
            }
        });
    }
    
    // Afficher/masquer les champs selon le type
    const typeSelect = document.getElementById('new_type');
    const valueInput = document.getElementById('new_value');
    
    if (typeSelect && valueInput) {
        typeSelect.addEventListener('change', function() {
            const type = this.value;
            
            switch (type) {
                case 'boolean':
                    valueInput.type = 'checkbox';
                    valueInput.value = '1';
                    break;
                case 'integer':
                    valueInput.type = 'number';
                    break;
                case 'json':
                    valueInput.type = 'hidden';
                    // Remplacer par un textarea
                    if (!valueInput.nextElementSibling || !valueInput.nextElementSibling.classList.contains('json-textarea')) {
                        const textarea = document.createElement('textarea');
                        textarea.className = 'form-control font-monospace json-textarea mt-2';
                        textarea.rows = 4;
                        textarea.placeholder = '{}';
                        textarea.name = 'new_value';
                        valueInput.parentNode.insertBefore(textarea, valueInput.nextSibling);
                        valueInput.style.display = 'none';
                    }
                    break;
                default:
                    valueInput.type = 'text';
                    // Supprimer le textarea JSON s'il existe
                    const jsonTextarea = valueInput.nextElementSibling;
                    if (jsonTextarea && jsonTextarea.classList.contains('json-textarea')) {
                        jsonTextarea.remove();
                    }
                    valueInput.style.display = 'block';
                    break;
            }
        });
        
        // Initialiser
        typeSelect.dispatchEvent(new Event('change'));
    }
});

// Recherche dans les paramètres
document.addEventListener('DOMContentLoaded', function() {
    const searchInput = document.createElement('input');
    searchInput.type = 'search';
    searchInput.className = 'form-control mb-3';
    searchInput.placeholder = 'Rechercher un paramètre...';
    searchInput.id = 'settingsSearch';
    
    const mainContent = document.querySelector('.col-lg-9 .tab-content');
    if (mainContent) {
        mainContent.parentNode.insertBefore(searchInput, mainContent);
    }
    
    searchInput.addEventListener('input', function() {
        const searchTerm = this.value.toLowerCase();
        const settingsRows = document.querySelectorAll('.setting-row');
        
        settingsRows.forEach(row => {
            const key = row.querySelector('.form-label').textContent.toLowerCase();
            const description = row.querySelector('.form-text') ? 
                              row.querySelector('.form-text').textContent.toLowerCase() : '';
            
            if (key.includes(searchTerm) || description.includes(searchTerm)) {
                row.style.display = '';
            } else {
                row.style.display = 'none';
            }
        });
    });
});
</script>

<?php
// Inclure le pied de page
include '../includes/footer.php';
?>
