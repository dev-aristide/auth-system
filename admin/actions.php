<?php
// admin/actions.php
require_once '../includes/config.php';
require_once '../includes/functions.php';

// Vérifier la connexion et le rôle administrateur
requireLogin();
$user = getUser();

if (!$user || $user['role'] !== 'admin') {
    header('Content-Type: application/json');
    echo json_encode(['success' => false, 'message' => 'Accès non autorisé']);
    exit;
}

// Récupérer l'action
$action = $_GET['action'] ?? ($_POST['action'] ?? '');

// Initialiser la réponse
header('Content-Type: application/json');

switch ($action) {
    case 'clear_cache':
        try {
            // Vider le cache système
            $cacheDir = '../cache/';
            $cleared = 0;
            
            if (is_dir($cacheDir)) {
                $files = glob($cacheDir . '*');
                foreach ($files as $file) {
                    if (is_file($file) && unlink($file)) {
                        $cleared++;
                    }
                }
            }
            
            // Journaliser l'action
            logAdminActivity($user['id'], 'clear_cache', "Cache système vidé: {$cleared} fichiers");
            
            echo json_encode([
                'success' => true,
                'message' => "{$cleared} fichiers supprimés du cache"
            ]);
            
        } catch (Exception $e) {
            echo json_encode([
                'success' => false,
                'message' => 'Erreur: ' . $e->getMessage()
            ]);
        }
        break;
        
    case 'backup_db':
        try {
            $dbConfig = [
                'host' => $_ENV['DB_HOST'] ?? 'localhost',
                'name' => $_ENV['DB_NAME'] ?? 'auth_system',
                'user' => $_ENV['DB_USER'] ?? 'root',
                'pass' => $_ENV['DB_PASS'] ?? ''
            ];
            
            $backupDir = '../backups/';
            if (!file_exists($backupDir)) {
                mkdir($backupDir, 0755, true);
            }
            
            $filename = 'backup_' . date('Y-m-d_H-i-s') . '.sql';
            $filepath = $backupDir . $filename;
            
            // Commande mysqldump
            $command = sprintf(
                'mysqldump --host=%s --user=%s --password=%s %s > %s',
                escapeshellarg($dbConfig['host']),
                escapeshellarg($dbConfig['user']),
                escapeshellarg($dbConfig['pass']),
                escapeshellarg($dbConfig['name']),
                escapeshellarg($filepath)
            );
            
            exec($command, $output, $returnVar);
            
            if ($returnVar === 0 && file_exists($filepath)) {
                // Compresser le fichier
                $zip = new ZipArchive();
                $zipFile = $backupDir . 'backup_' . date('Y-m-d_H-i-s') . '.zip';
                
                if ($zip->open($zipFile, ZipArchive::CREATE) === TRUE) {
                    $zip->addFile($filepath, $filename);
                    $zip->close();
                    
                    // Supprimer le fichier SQL original
                    unlink($filepath);
                    
                    logAdminActivity($user['id'], 'backup_db', "Sauvegarde BD créée: {$zipFile}");
                    
                    echo json_encode([
                        'success' => true,
                        'message' => 'Sauvegarde créée',
                        'filename' => basename($zipFile),
                        'size' => filesize($zipFile)
                    ]);
                } else {
                    throw new Exception('Impossible de créer l\'archive ZIP');
                }
            } else {
                throw new Exception('Échec de la sauvegarde MySQL');
            }
            
        } catch (Exception $e) {
            echo json_encode([
                'success' => false,
                'message' => 'Erreur: ' . $e->getMessage()
            ]);
        }
        break;
        
    case 'system_report':
        try {
            $email = json_decode(file_get_contents('php://input'), true)['email'] ?? '';
            
            if (!validateEmail($email)) {
                throw new Exception('Adresse email invalide');
            }
            
            // Générer le rapport
            $report = generateSystemReport();
            
            // Envoyer le rapport
            $subject = "Rapport système - " . date('d/m/Y H:i:s');
            $body = $report;
            
            if (sendEmail($email, $subject, $body)) {
                logAdminActivity($user['id'], 'system_report', "Rapport système envoyé à {$email}");
                
                echo json_encode([
                    'success' => true,
                    'message' => 'Rapport envoyé avec succès'
                ]);
            } else {
                throw new Exception('Échec de l\'envoi de l\'email');
            }
            
        } catch (Exception $e) {
            echo json_encode([
                'success' => false,
                'message' => 'Erreur: ' . $e->getMessage()
            ]);
        }
        break;
        
    default:
        echo json_encode([
            'success' => false,
            'message' => 'Action non reconnue'
        ]);
}

// Fonction pour générer un rapport système
function generateSystemReport() {
    $report = "<h2>Rapport système</h2>";
    $report .= "<p>Généré le: " . date('d/m/Y H:i:s') . "</p>";
    
    // Statistiques
    $stats = getSystemStats();
    $report .= "<h3>Statistiques</h3>";
    $report .= "<ul>";
    $report .= "<li>Utilisateurs totaux: " . $stats['total_users'] . "</li>";
    $report .= "<li>Sessions actives: " . $stats['active_sessions'] . "</li>";
    $report .= "<li>Nouveaux aujourd'hui: " . $stats['active_today'] . "</li>";
    $report .= "<li>Échecs connexion: " . $stats['failed_logins_today'] . "</li>";
    $report .= "</ul>";
    
    // Informations serveur
    $serverInfo = getServerInfo();
    $report .= "<h3>Serveur</h3>";
    $report .= "<ul>";
    $report .= "<li>PHP: " . $serverInfo['php_version'] . "</li>";
    $report .= "<li>MySQL: " . $serverInfo['mysql_version'] . "</li>";
    $report .= "<li>Mémoire: " . $serverInfo['php_memory_limit'] . "</li>";
    $report .= "<li>Espace disque: " . $serverInfo['disk_used_percent'] . " utilisé</li>";
    $report .= "</ul>";
    
    // Alertes
    $alerts = getSystemAlerts();
    if (!empty($alerts)) {
        $report .= "<h3>Alertes</h3>";
        $report .= "<ul>";
        foreach ($alerts as $alert) {
            $report .= "<li>" . $alert['message'] . "</li>";
        }
        $report .= "</ul>";
    }
    
    return $report;
}
?>
