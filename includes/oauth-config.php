<?php
// oauth-config.php
require_once 'config.php';
require_once 'functions.php';

class OAuthManager {
    private static $instance = null;
    private $providers = [];
    private $userData = null;
    
    private function __construct() {
        global $oauthConfig;
        
        // Initialiser les fournisseurs OAuth
        $this->initializeProviders($oauthConfig);
    }
    
    public static function getInstance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }
    
    private function initializeProviders($config) {
        // Google OAuth
        $this->providers['google'] = [
            'config' => $config['google'],
            'auth_url' => 'https://accounts.google.com/o/oauth2/auth',
            'token_url' => 'https://oauth2.googleapis.com/token',
            'userinfo_url' => 'https://www.googleapis.com/oauth2/v3/userinfo',
            'scope' => implode(' ', $config['google']['scope'])
        ];
        
        // Facebook OAuth
        $this->providers['facebook'] = [
            'config' => $config['facebook'],
            'auth_url' => 'https://www.facebook.com/' . $config['facebook']['graph_api_version'] . '/dialog/oauth',
            'token_url' => 'https://graph.facebook.com/' . $config['facebook']['graph_api_version'] . '/oauth/access_token',
            'userinfo_url' => 'https://graph.facebook.com/' . $config['facebook']['graph_api_version'] . '/me',
            'scope' => implode(',', $config['facebook']['scope']),
            'fields' => 'id,name,email,first_name,last_name,picture'
        ];
        
        // Microsoft OAuth
        $this->providers['microsoft'] = [
            'config' => $config['microsoft'],
            'auth_url' => 'https://login.microsoftonline.com/' . $config['microsoft']['tenant_id'] . '/oauth2/v2.0/authorize',
            'token_url' => 'https://login.microsoftonline.com/' . $config['microsoft']['tenant_id'] . '/oauth2/v2.0/token',
            'userinfo_url' => 'https://graph.microsoft.com/v1.0/me',
            'scope' => implode(' ', $config['microsoft']['scope'])
        ];
    }
    
    public function getProvider($provider) {
        if (!isset($this->providers[$provider])) {
            throw new Exception("Provider $provider not supported");
        }
        
        return $this->providers[$provider];
    }
    
    public function getAuthUrl($provider, $state = null) {
        $providerConfig = $this->getProvider($provider);
        
        $params = [
            'client_id' => $providerConfig['config']['client_id'],
            'redirect_uri' => $providerConfig['config']['redirect_uri'],
            'response_type' => 'code',
            'scope' => $providerConfig['scope'] ?? '',
            'state' => $state ?? generateToken(16),
            'access_type' => 'online',
            'prompt' => 'select_account'
        ];
        
        // Paramètres spécifiques aux providers
        switch ($provider) {
            case 'facebook':
                $params['display'] = 'popup';
                break;
            case 'microsoft':
                $params['response_mode'] = 'query';
                break;
        }
        
        return $providerConfig['auth_url'] . '?' . http_build_query($params);
    }
    
    public function getAccessToken($provider, $code) {
        $providerConfig = $this->getProvider($provider);
        
        $params = [
            'client_id' => $providerConfig['config']['client_id'],
            'client_secret' => $providerConfig['config']['client_secret'],
            'redirect_uri' => $providerConfig['config']['redirect_uri'],
            'code' => $code,
            'grant_type' => 'authorization_code'
        ];
        
        $response = $this->makeRequest($providerConfig['token_url'], 'POST', $params);
        
        if (!isset($response['access_token'])) {
            throw new Exception("Failed to get access token from $provider");
        }
        
        return $response['access_token'];
    }
    
    public function getUserInfo($provider, $accessToken) {
        $providerConfig = $this->getProvider($provider);
        
        switch ($provider) {
            case 'google':
                return $this->getGoogleUserInfo($accessToken, $providerConfig);
                
            case 'facebook':
                return $this->getFacebookUserInfo($accessToken, $providerConfig);
                
            case 'microsoft':
                return $this->getMicrosoftUserInfo($accessToken, $providerConfig);
                
            default:
                throw new Exception("Provider $provider not implemented");
        }
    }
    
    private function getGoogleUserInfo($accessToken, $providerConfig) {
        $url = $providerConfig['userinfo_url'];
        $headers = ["Authorization: Bearer $accessToken"];
        
        $response = $this->makeRequest($url, 'GET', [], $headers);
        
        return [
            'id' => $response['sub'] ?? null,
            'email' => $response['email'] ?? null,
            'verified_email' => $response['email_verified'] ?? false,
            'first_name' => $response['given_name'] ?? '',
            'last_name' => $response['family_name'] ?? '',
            'full_name' => $response['name'] ?? '',
            'avatar' => $response['picture'] ?? '',
            'locale' => $response['locale'] ?? 'fr',
            'provider' => 'google'
        ];
    }
    
    private function getFacebookUserInfo($accessToken, $providerConfig) {
        $url = $providerConfig['userinfo_url'];
        $params = [
            'fields' => $providerConfig['fields'],
            'access_token' => $accessToken
        ];
        
        $response = $this->makeRequest($url . '?' . http_build_query($params), 'GET');
        
        return [
            'id' => $response['id'] ?? null,
            'email' => $response['email'] ?? null,
            'first_name' => $response['first_name'] ?? '',
            'last_name' => $response['last_name'] ?? '',
            'full_name' => $response['name'] ?? '',
            'avatar' => $response['picture']['data']['url'] ?? '',
            'provider' => 'facebook'
        ];
    }
    
    private function getMicrosoftUserInfo($accessToken, $providerConfig) {
        $url = $providerConfig['userinfo_url'];
        $headers = [
            "Authorization: Bearer $accessToken",
            "Content-Type: application/json"
        ];
        
        $response = $this->makeRequest($url, 'GET', [], $headers);
        
        return [
            'id' => $response['id'] ?? null,
            'email' => $response['mail'] ?? $response['userPrincipalName'] ?? null,
            'first_name' => $response['givenName'] ?? '',
            'last_name' => $response['surname'] ?? '',
            'full_name' => $response['displayName'] ?? '',
            'avatar' => null, // Microsoft nécessite une permission supplémentaire pour l'avatar
            'provider' => 'microsoft'
        ];
    }
    
    private function makeRequest($url, $method = 'GET', $params = [], $headers = []) {
        $ch = curl_init();
        
        $defaultHeaders = [
            'Accept: application/json',
            'User-Agent: OAuth-Client/1.0'
        ];
        
        $headers = array_merge($defaultHeaders, $headers);
        
        curl_setopt_array($ch, [
            CURLOPT_URL => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 10,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2
        ]);
        
        if ($method === 'POST') {
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($params));
        }
        
        $response = curl_exec($ch);
        $error = curl_error($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        
        curl_close($ch);
        
        if ($error) {
            throw new Exception("cURL Error: $error");
        }
        
        if ($httpCode !== 200) {
            throw new Exception("HTTP Error $httpCode: $response");
        }
        
        $data = json_decode($response, true);
        
        if (json_last_error() !== JSON_ERROR_NONE) {
            throw new Exception("Invalid JSON response");
        }
        
        if (isset($data['error'])) {
            throw new Exception("API Error: " . json_encode($data['error']));
        }
        
        return $data;
    }
    
    public function handleOAuthCallback($provider) {
        try {
            if (!isset($_GET['code'])) {
                throw new Exception("Code d'autorisation manquant");
            }
            
            if (isset($_GET['error'])) {
                throw new Exception("Erreur OAuth: " . $_GET['error']);
            }
            
            // Vérifier l'état CSRF
            if (!isset($_GET['state']) || !isset($_SESSION['oauth_state'])) {
                throw new Exception("État de sécurité invalide");
            }
            
            if ($_GET['state'] !== $_SESSION['oauth_state']) {
                throw new Exception("État CSRF invalide");
            }
            
            // Récupérer le token d'accès
            $accessToken = $this->getAccessToken($provider, $_GET['code']);
            
            // Récupérer les infos utilisateur
            $userInfo = $this->getUserInfo($provider, $accessToken);
            
            // Nettoyer la session
            unset($_SESSION['oauth_state']);
            
            return $userInfo;
            
        } catch (Exception $e) {
            error_log("OAuth Error: " . $e->getMessage());
            addFlash('error', 'Erreur lors de la connexion avec ' . ucfirst($provider));
            return false;
        }
    }
    
    public function processOAuthUser($userInfo) {
        try {
            if (!$userInfo || !isset($userInfo['id']) || !isset($userInfo['email'])) {
                throw new Exception("Informations utilisateur incomplètes");
            }
            
            $provider = $userInfo['provider'];
            $providerId = $userInfo['id'];
            $email = strtolower(trim($userInfo['email']));
            
            // Vérifier si l'utilisateur existe déjà avec ce provider
            $sql = "SELECT * FROM users WHERE provider = ? AND provider_id = ? AND is_active = TRUE";
            $user = db()->fetch($sql, [$provider, $providerId]);
            
            if (!$user) {
                // Vérifier si l'email existe déjà (fusion de compte)
                $sql = "SELECT * FROM users WHERE email = ? AND is_active = TRUE";
                $existingUser = db()->fetch($sql, [$email]);
                
                if ($existingUser) {
                    // Fusionner les comptes
                    $sql = "UPDATE users SET 
                            provider = ?, 
                            provider_id = ?, 
                            email_verified = TRUE,
                            updated_at = NOW()
                            WHERE id = ?";
                    
                    db()->execute($sql, [$provider, $providerId, $existingUser['id']]);
                    $user = $existingUser;
                } else {
                    // Créer un nouvel utilisateur
                    $username = $this->generateUsername($userInfo);
                    
                    $sql = "INSERT INTO users (
                            username, email, first_name, last_name,
                            provider, provider_id, avatar_url,
                            email_verified, is_active, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, TRUE, TRUE, NOW())";
                    
                    $userId = db()->insert($sql, [
                        $username,
                        $email,
                        $userInfo['first_name'],
                        $userInfo['last_name'],
                        $provider,
                        $providerId,
                        $userInfo['avatar']
                    ]);
                    
                    $user = getUserById($userId);
                }
            }
            
            // Créer ou mettre à jour la session
            $sessionToken = createUserSession($user['id']);
            
            // Mettre à jour les informations utilisateur si nécessaire
            if ($userInfo['avatar'] && !$user['avatar_url']) {
                db()->execute(
                    "UPDATE users SET avatar_url = ?, updated_at = NOW() WHERE id = ?",
                    [$userInfo['avatar'], $user['id']]
                );
            }
            
            // Définir la session
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['user_token'] = $sessionToken;
            $_SESSION['username'] = $user['username'];
            $_SESSION['email'] = $user['email'];
            $_SESSION['provider'] = $user['provider'];
            
            // Journaliser la connexion
            recordLoginAttempt($email, true);
            
            addFlash('success', "Connexion avec $provider réussie !");
            return true;
            
        } catch (Exception $e) {
            error_log("OAuth Processing Error: " . $e->getMessage());
            addFlash('error', 'Erreur lors du traitement de la connexion');
            return false;
        }
    }
    
    private function generateUsername($userInfo) {
        $base = strtolower($userInfo['first_name'] . $userInfo['last_name']);
        $base = preg_replace('/[^a-z0-9]/', '', $base);
        
        if (empty($base)) {
            $base = 'user' . rand(1000, 9999);
        }
        
        // Vérifier si le nom d'utilisateur existe déjà
        $counter = 1;
        $username = $base;
        
        while (db()->exists('users', 'username = ?', [$username])) {
            $username = $base . $counter;
            $counter++;
            
            if ($counter > 100) {
                $username = $base . '_' . generateToken(8);
                break;
            }
        }
        
        return $username;
    }
    
    public function getSupportedProviders() {
        return array_keys($this->providers);
    }
    
    public function isProviderEnabled($provider) {
        $providerConfig = $this->getProvider($provider);
        return !empty($providerConfig['config']['client_id']) && 
               !empty($providerConfig['config']['client_secret']);
    }
    
    public function getProviderButton($provider) {
        if (!$this->isProviderEnabled($provider)) {
            return '';
        }
        
        $icons = [
            'google' => 'https://www.google.com/favicon.ico',
            'facebook' => 'https://www.facebook.com/favicon.ico',
            'microsoft' => 'https://www.microsoft.com/favicon.ico'
        ];
        
        $colors = [
            'google' => '#4285F4',
            'facebook' => '#1877F2',
            'microsoft' => '#00A4EF'
        ];
        
        $labels = [
            'google' => 'Google',
            'facebook' => 'Facebook',
            'microsoft' => 'Microsoft'
        ];
        
        $state = generateToken(16);
        $_SESSION['oauth_state'] = $state;
        $authUrl = $this->getAuthUrl($provider, $state);
        
        return sprintf(
            '<a href="%s" class="oauth-btn oauth-btn-%s" style="background-color: %s;">
                <img src="%s" alt="%s">
                <span>Continuer avec %s</span>
            </a>',
            htmlspecialchars($authUrl),
            $provider,
            $colors[$provider],
            $icons[$provider],
            ucfirst($provider),
            $labels[$provider]
        );
    }
}

// Fonction helper globale
function oauth() {
    return OAuthManager::getInstance();
}

// Fonctions spécifiques pour chaque provider
function googleAuthUrl() {
    return oauth()->getAuthUrl('google');
}

function facebookAuthUrl() {
    return oauth()->getAuthUrl('facebook');
}

function microsoftAuthUrl() {
    return oauth()->getAuthUrl('microsoft');
}

function handleOAuthRedirect() {
    if (isset($_GET['provider'])) {
        $provider = sanitize($_GET['provider']);
        
        if (in_array($provider, oauth()->getSupportedProviders())) {
            $state = generateToken(16);
            $_SESSION['oauth_state'] = $state;
            
            $authUrl = oauth()->getAuthUrl($provider, $state);
            redirect($authUrl);
        }
    }
    
    addFlash('error', 'Provider OAuth non supporté');
    redirect('login.php');
}

function processOAuthCallback($provider) {
    $userInfo = oauth()->handleOAuthCallback($provider);
    
    if ($userInfo) {
        if (oauth()->processOAuthUser($userInfo)) {
            redirect('dashboard.php');
        }
    }
    
    redirect('login.php');
}
?>
