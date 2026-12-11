<?php
declare(strict_types=1);

define('APP_ROOT', dirname(__DIR__));
define('STORAGE', APP_ROOT . '/storage');

if (!is_dir(STORAGE)) {
    @mkdir(STORAGE, 0700, true);
}

$configFile = APP_ROOT . '/config.php';
if (!is_file($configFile)) {
    http_response_code(503);
    exit('Configuração ausente. Copie config.example.php para config.php e configure o acesso.');
}
$config = require $configFile;
if (!is_array($config) || empty($config['admin_password_hash']) || str_contains((string)$config['admin_password_hash'], 'COLE_AQUI')) {
    http_response_code(503);
    exit('Configure admin_password_hash em config.php antes de usar.');
}

$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
session_name('phpscan_session');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => $https,
    'httponly' => true,
    'samesite' => 'Strict'
]);
if (session_status() !== PHP_SESSION_ACTIVE) session_start();

require_once __DIR__ . '/scanner.php';

function e(string $value): string { return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function csrf_token(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}
function require_csrf(): void {
    $sent = (string)($_POST['csrf'] ?? '');
    if (!$sent || !hash_equals(csrf_token(), $sent)) {
        http_response_code(419); exit('Token de segurança inválido. Atualize a página e tente novamente.');
    }
}
function is_logged_in(): bool { return !empty($_SESSION['authenticated']); }
function require_login(): void {
    if (!is_logged_in()) { header('Location: index.php'); exit; }
}
function audit_event(string $event, array $details = []): void {
    $row = ['time' => date(DATE_ATOM), 'event' => $event, 'ip' => $_SERVER['REMOTE_ADDR'] ?? 'unknown', 'details' => $details];
    $file = STORAGE . '/audit.jsonl';
    file_put_contents($file, json_encode($row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . PHP_EOL, FILE_APPEND | LOCK_EX);
}
function load_reports(): array {
    $files = glob(STORAGE . '/report-*.json') ?: [];
    rsort($files);
    $out = [];
    foreach (array_slice($files, 0, 30) as $f) {
        $data = json_decode((string)file_get_contents($f), true);
        if (is_array($data)) $out[] = $data;
    }
    return $out;
}
