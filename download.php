<?php
declare(strict_types=1);
require __DIR__ . '/app/bootstrap.php';
require_login();
$id = (string)($_GET['id'] ?? '');
if (!preg_match('/^[a-zA-Z0-9-]+$/', $id)) { http_response_code(400); exit('ID inválido.'); }
$file = STORAGE . '/report-' . basename($id) . '.json';
if (!is_file($file)) { http_response_code(404); exit('Relatório não encontrado.'); }
audit_event('report_downloaded', ['report'=>$id]);
header('Content-Type: application/json; charset=utf-8');
header('Content-Disposition: attachment; filename="security-report-' . $id . '.json"');
header('X-Content-Type-Options: nosniff');
readfile($file);
