<?php
declare(strict_types=1);
// Teste de prova do scanner: varre a pasta exemplo/ e confere as deteccoes.
// Uso: php testar_scanner.php   (exit 0 = passou, 1 = falhou)
define('APP_ROOT', __DIR__);
require __DIR__ . '/app/scanner.php';

$report = run_scan([
    'scan_root' => __DIR__ . '/exemplo',
    'max_files' => 100,
    'max_file_bytes' => 2 * 1024 * 1024,
    'max_scan_seconds' => 30,
]);

$falhas = 0;
function confere(bool $cond, string $nome): void {
    global $falhas;
    echo ($cond ? "[OK] " : "[FALHOU] ") . $nome . PHP_EOL;
    if (!$cond) $falhas++;
}
$ids = array_column($report['findings'], 'id');
confere($report['files_scanned'] === 2, 'examinou os 2 arquivos de exemplo');
confere(in_array('PHP001', $ids, true), 'detectou eval() como CRITICO');
confere(in_array('PHP003', $ids, true), 'detectou SQL dinamico');
confere(in_array('PHP006', $ids, true), 'detectou md5() para senha');
confere(in_array('PHP009', $ids, true), 'detectou echo sem escape (XSS)');
confere(in_array('PHP010', $ids, true), 'detectou phpinfo()');
confere(($report['summary']['CRITICO'] ?? 0) >= 1, 'resumo tem pelo menos 1 CRITICO');
$criticosSeguro = array_filter($report['findings'], fn($f) => $f['file'] === 'seguro.php' && $f['severity'] === 'CRITICO');
confere(count($criticosSeguro) === 0, 'arquivo seguro sem achado CRITICO');
echo "Arquivos: {$report['files_scanned']} | Ocorrencias: {$report['total_findings']} | " .
     "CRITICO {$report['summary']['CRITICO']} ALTO {$report['summary']['ALTO']} " .
     "MEDIO {$report['summary']['MEDIO']} BAIXO {$report['summary']['BAIXO']}" . PHP_EOL;
if ($falhas > 0) { echo "FALHOU: $falhas verificacao(oes)" . PHP_EOL; exit(1); }
echo "OK - todos os testes passaram" . PHP_EOL;
