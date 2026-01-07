<?php
// logout.php
require_once 'includes/config.php';
require_once 'includes/functions.php';

// Récupérer l'utilisateur avant la déconnexion pour les logs
$user = getUser();

// Déconnexion de toutes les sessions ou seulement la session actuelle
$everywhere = isset($_GET['everywhere']) && $_GET['everywhere'] === '1';

// Supprimer le cookie "Se souvenir de moi" si présent
if (isset($_COOKIE['remember_token'])) {
    $token = $_COOKIE['remember_token'];
    
    // Supprimer le token de la base de données
    db()->execute(
        "DELETE FROM remember_tokens WHERE token = ?",
        [$token]
    );
    
    // Supprimer le cookie
    setcookie('remember_token', '', time() - 3600, '/', '', true, true);
}

// Déconnecter l'utilisateur
logout($everywhere);

// Journalisation
if ($user) {
    error_log("User logout: {$user['email']} (everywhere: " . ($everywhere ? 'yes' : 'no') . ")");
}

// Message de déconnexion
addFlash('info', 'Vous avez été déconnecté avec succès.');

// Rediriger vers la page de connexion
redirect('login.php');
?>
