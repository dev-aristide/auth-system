<?php
// index.php
require_once 'includes/config.php';
require_once 'includes/functions.php';

// Rediriger vers le tableau de bord si connecté
if (isLoggedIn()) {
    redirect('dashboard.php');
}

// Sinon, rediriger vers la page de connexion
redirect('login.php');
?>
