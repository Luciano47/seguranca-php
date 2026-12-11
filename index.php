<?php
declare(strict_types=1);
require __DIR__ . '/app/bootstrap.php';

$error = '';
if (isset($_GET['logout'])) {
    if (is_logged_in()) audit_event('logout');
    $_SESSION = []; session_destroy(); header('Location: index.php'); exit;
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login'])) {
    require_csrf();
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
    $attempts = $_SESSION['login_attempts'] ?? ['count'=>0,'since'=>time()];
    if (time() - (int)$attempts['since'] > 900) $attempts = ['count'=>0,'since'=>time()];
    if ((int)$attempts['count'] >= 8) $error = 'Muitas tentativas. Aguarde 15 minutos.';
    elseif (password_verify((string)($_POST['password'] ?? ''), (string)$config['admin_password_hash'])) {
        session_regenerate_id(true); $_SESSION['authenticated'] = true; $_SESSION['login_attempts'] = ['count'=>0,'since'=>time()];
        audit_event('login_success'); header('Location: index.php'); exit;
    } else {
        $attempts['count']++; $_SESSION['login_attempts'] = $attempts; audit_event('login_failed', ['attempt'=>$attempts['count']]); $error = 'Senha incorreta.';
    }
}
if (!is_logged_in()) {
?><!doctype html><html lang="pt-br"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>PHP Security Scanner</title><link rel="stylesheet" href="style.css"></head><body class="login-bg"><main class="login-card"><div class="brand-mark">盾</div><h1>PHP Security Scanner</h1><p class="muted">Acesso administrativo</p><?php if($error): ?><div class="alert"><?=e($error)?></div><?php endif; ?><form method="post"><input type="hidden" name="csrf" value="<?=e(csrf_token())?>"><label>Senha administrativa</label><input type="password" name="password" required autofocus autocomplete="current-password"><button class="primary" name="login" value="1">Entrar no painel</button></form><p class="tiny">Acesso protegido. Use HTTPS.</p></main></body></html><?php exit; }

$notice = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['start_scan'])) {
    require_csrf();
    try {
        $report = run_scan($config);
        $file = STORAGE . '/report-' . $report['id'] . '.json';
        file_put_contents($file, json_encode($report, JSON_PRETTY_PRINT|JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES), LOCK_EX);
        audit_event('scan_completed', ['report'=>$report['id'],'files'=>$report['files_scanned'],'findings'=>$report['total_findings']]);
        header('Location: index.php?report=' . rawurlencode($report['id'])); exit;
    } catch (Throwable $ex) { $notice = $ex->getMessage(); audit_event('scan_error', ['message'=>$ex->getMessage()]); }
}
$reports = load_reports();
$selected = null;
if (!empty($_GET['report']) && preg_match('/^[a-zA-Z0-9-]+$/', (string)$_GET['report'])) {
    $p = STORAGE . '/report-' . basename((string)$_GET['report']) . '.json';
    if (is_file($p)) $selected = json_decode((string)file_get_contents($p), true);
}
if (!$selected && $reports) $selected = $reports[0];
?><!doctype html><html lang="pt-br"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>PHP Security Scanner</title><link rel="stylesheet" href="style.css"></head><body><header class="topbar"><div class="brand"><span class="brand-mark small">盾</span><div><strong>PHP Security Scanner</strong><small>Auditoria defensiva de código</small></div></div><a class="logout" href="?logout=1">Sair</a></header><main class="container"><section class="hero"><div><span class="eyebrow">CENTRAL DE SEGURANÇA</span><h1>Visão geral</h1><p>Analise o código PHP autorizado e acompanhe evidências por arquivo e linha.</p></div><form method="post"><input type="hidden" name="csrf" value="<?=e(csrf_token())?>"><button class="primary" name="start_scan" value="1">▶ Iniciar varredura</button></form></section>
<?php if($notice): ?><div class="alert"><?=e($notice)?></div><?php endif; ?>
<?php if($selected): ?><section class="stats"><div class="stat"><span>Arquivos examinados</span><strong><?=number_format((int)$selected['files_scanned'],0,',','.')?></strong></div><div class="stat"><span>Ocorrências</span><strong><?=number_format((int)$selected['total_findings'],0,',','.')?></strong></div><div class="stat"><span>Tempo</span><strong><?=e((string)$selected['duration_seconds'])?>s</strong></div><div class="stat"><span>Ignorados/limites</span><strong><?=number_format((int)$selected['skipped'],0,',','.')?></strong></div></section>
<section class="severity-grid"><?php foreach(['CRITICO'=>'critical','ALTO'=>'high','MEDIO'=>'medium','BAIXO'=>'low'] as $label=>$class): ?><div class="severity <?=$class?>"><span><?=e($label)?></span><strong><?= (int)($selected['summary'][$label] ?? 0) ?></strong></div><?php endforeach; ?></section>
<section class="panel"><div class="panel-head"><div><h2>Vulnerabilidades identificadas</h2><p class="muted">Relatório: <?=e($selected['id'])?> · <?=e(date('d/m/Y H:i', strtotime($selected['created_at'])))?></p></div><a class="secondary" href="download.php?id=<?=e($selected['id'])?>">Baixar JSON</a></div>
<?php if(empty($selected['findings'])): ?><div class="empty">Nenhuma ocorrência identificada nesta varredura. Isso não garante que o sistema esteja livre de vulnerabilidades.</div><?php else: ?><div class="table-wrap"><table><thead><tr><th>Nível</th><th>Problema</th><th>Localização</th><th>Recomendação</th></tr></thead><tbody><?php foreach($selected['findings'] as $f): ?><tr><td><span class="pill <?=strtolower(e($f['severity']))?>"><?=e($f['severity'])?></span></td><td><strong><?=e($f['title'])?></strong><small><?=e($f['id'])?> · <?=e($f['why'])?></small><code><?=e($f['evidence'])?></code></td><td class="location"><?=e($f['file'])?><br><small>Linha <?= (int)$f['line'] ?></small></td><td><?=e($f['fix'])?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?><p class="disclaimer"><?=e($selected['notice'])?></p></section><?php else: ?><section class="panel empty">Ainda não há relatórios. Inicie uma varredura para começar.</section><?php endif; ?>
<section class="panel"><h2>Histórico de auditorias</h2><?php if(!$reports): ?><p class="muted">Nenhuma auditoria registrada.</p><?php else: ?><div class="history"><?php foreach($reports as $r): ?><a href="?report=<?=e($r['id'])?>"><span><strong><?=e($r['id'])?></strong><small><?=e(date('d/m/Y H:i',strtotime($r['created_at'])))?></small></span><span><?= (int)$r['files_scanned'] ?> arquivos · <?= (int)$r['total_findings'] ?> ocorrências</span></a><?php endforeach; ?></div><?php endif; ?></section>
<section class="note"><strong>Escopo configurado:</strong> <?=e((string)$config['scan_root'])?><br>O scanner só lê arquivos PHP dentro desse diretório, não executa payloads, não tenta explorar sistemas e não altera os arquivos examinados.</section></main><footer>PHP Security Scanner 2.0 · Auditoria estática defensiva</footer></body></html>
