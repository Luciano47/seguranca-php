<?php
declare(strict_types=1);

function scanner_rules(): array {
    return [
        ['id'=>'PHP001','severity'=>'CRITICO','title'=>'Uso de eval()','pattern'=>'/\\beval\\s*\\(/i','why'=>'eval executa texto como código PHP. Pode permitir execução arbitrária quando recebe dados controláveis.','fix'=>'Remova eval; use lógica explícita e funções seguras.'],
        ['id'=>'PHP002','severity'=>'ALTO','title'=>'Comando do sistema operacional','pattern'=>'/\\b(shell_exec|system|passthru|proc_open|popen)\\s*\\(/i','why'=>'Funções de shell podem permitir injeção de comandos se argumentos forem influenciáveis pelo usuário.','fix'=>'Evite shell. Se indispensável, use lista permitida, escapes específicos e argumentos separados.'],
        ['id'=>'PHP003','severity'=>'ALTO','title'=>'Possível SQL montado dinamicamente','pattern'=>'/(SELECT|INSERT|UPDATE|DELETE)\\b.{0,180}(\\$_(GET|POST|REQUEST)|\\.\\s*\\$)/is','why'=>'A consulta parece concatenar ou incorporar entrada dinâmica. Confirme se há prepared statements.','fix'=>'Use PDO ou MySQLi com parâmetros preparados; nunca concatene entrada em SQL.'],
        ['id'=>'PHP004','severity'=>'ALTO','title'=>'Inclusão dinâmica de arquivo','pattern'=>'/\\b(include|require)(_once)?\\s*\\(?\\s*\\$/i','why'=>'Caminhos de include controlados externamente podem causar inclusão local ou remota de arquivos.','fix'=>'Use caminhos fixos ou allowlist; nunca aceite caminho bruto do usuário.'],
        ['id'=>'PHP005','severity'=>'ALTO','title'=>'Desserialização de dados não confiáveis','pattern'=>'/\\bunserialize\\s*\\(/i','why'=>'unserialize em dados não confiáveis pode acionar magic methods e cadeias de objetos perigosas.','fix'=>'Não desserialize dados externos; prefira JSON e valide o esquema.'],
        ['id'=>'PHP006','severity'=>'MEDIO','title'=>'Hash legado para senha','pattern'=>'/\\b(md5|sha1)\\s*\\(/i','why'=>'MD5 e SHA-1 não são apropriados para armazenar senhas.','fix'=>'Use password_hash() e password_verify() com algoritmo padrão atualizado.'],
        ['id'=>'PHP007','severity'=>'MEDIO','title'=>'Entrada externa identificada','pattern'=>'/\\$_(GET|POST|REQUEST|COOKIE)\\s*\\[/i','why'=>'Entrada externa exige validação contextual e codificação de saída. Esta ocorrência isolada não prova vulnerabilidade.','fix'=>'Valide por tipo e contexto; use consultas preparadas e htmlspecialchars na saída HTML.'],
        ['id'=>'PHP008','severity'=>'MEDIO','title'=>'Upload de arquivo','pattern'=>'/\\b(move_uploaded_file|\\$_FILES)\\b/i','why'=>'Uploads precisam validar tamanho, MIME real, extensão e nome; armazenamento executável é perigoso.','fix'=>'Use allowlist, limite de tamanho, nome aleatório e armazene fora da raiz pública.'],
        ['id'=>'PHP009','severity'=>'MEDIO','title'=>'Possível saída HTML sem escape','pattern'=>'/\\becho\\s+\\$_(GET|POST|REQUEST|COOKIE)\\b/i','why'=>'Imprimir entrada diretamente pode causar XSS. O padrão é heurístico e exige revisão.','fix'=>'Aplique htmlspecialchars($valor, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8") ao gerar HTML.'],
        ['id'=>'PHP010','severity'=>'BAIXO','title'=>'Exposição de phpinfo()','pattern'=>'/\\bphpinfo\\s*\\(/i','why'=>'phpinfo pode revelar caminhos, módulos e configurações do servidor.','fix'=>'Remova ou restrinja a função em produção.'],
        ['id'=>'PHP011','severity'=>'MEDIO','title'=>'Possível configuração de erro exposta','pattern'=>'/display_errors\\s*=\\s*On/i','why'=>'Exibir erros em produção pode revelar detalhes internos.','fix'=>'Desative display_errors em produção e registre erros em log privado.'],
        ['id'=>'PHP012','severity'=>'MEDIO','title'=>'Uso de extract()','pattern'=>'/\\bextract\\s*\\(/i','why'=>'extract pode sobrescrever variáveis e criar comportamento inesperado com dados não confiáveis.','fix'=>'Evite extract; leia explicitamente as chaves esperadas.'],
        ['id'=>'PHP013','severity'=>'ALTO','title'=>'Permissão de arquivo potencialmente insegura','pattern'=>'/chmod\\s*\\([^,]+,\\s*0?777\\s*\)/i','why'=>'Permissões amplas podem permitir alteração indevida de arquivos.','fix'=>'Aplique menor privilégio, por exemplo 0640/0750 conforme o ambiente.'],
    ];
}

function run_scan(array $config): array {
    $root = realpath((string)($config['scan_root'] ?? ''));
    if (!$root || !is_dir($root)) throw new RuntimeException('Diretório de auditoria inválido.');
    $app = realpath(APP_ROOT);
    $maxFiles = max(1, min(20000, (int)($config['max_files'] ?? 5000)));
    $maxBytes = max(1024, min(10 * 1024 * 1024, (int)($config['max_file_bytes'] ?? 2097152)));
    $maxSeconds = max(5, min(120, (int)($config['max_scan_seconds'] ?? 45)));
    $start = microtime(true);
    $count = 0; $skipped = 0; $findings = [];
    $rules = scanner_rules();
    $excludedDirs = ['.git','node_modules','vendor','storage','cache','tmp'];

    $iterator = new RecursiveIteratorIterator(
        new RecursiveCallbackFilterIterator(
            new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
            function ($current, $key, $iterator) use ($excludedDirs, $app, $root) {
                if ($current->isLink()) return false;
                if ($current->isDir() && in_array($current->getFilename(), $excludedDirs, true)) return false;
                // Nao varre o proprio scanner (app/ e storage/), mas permite
                // varrer outras pastas do projeto, como exemplo/.
                $real = $current->getRealPath();
                if ($real && $app) {
                    foreach (['app', 'storage'] as $interno) {
                        $dir = $app . DIRECTORY_SEPARATOR . $interno;
                        if ($real === $dir || str_starts_with($real, $dir . DIRECTORY_SEPARATOR)) return false;
                    }
                }
                return true;
            }
        ), RecursiveIteratorIterator::LEAVES_ONLY
    );

    foreach ($iterator as $file) {
        if (microtime(true) - $start > $maxSeconds) { $skipped++; break; }
        if (!$file->isFile() || strtolower($file->getExtension()) !== 'php') continue;
        if ($file->isLink()) continue;
        $path = $file->getRealPath();
        if (!$path || !str_starts_with($path, $root . DIRECTORY_SEPARATOR)) continue;
        if (filesize($path) > $maxBytes) { $skipped++; continue; }
        if ($count >= $maxFiles) { $skipped++; break; }
        $count++;
        $contents = @file_get_contents($path);
        if ($contents === false) { $skipped++; continue; }
        $lines = preg_split('/\r\n|\r|\n/', $contents) ?: [];
        foreach ($lines as $lineNo => $line) {
            foreach ($rules as $rule) {
                if (@preg_match($rule['pattern'], $line)) {
                    $findings[] = [
                        'id'=>$rule['id'], 'severity'=>$rule['severity'], 'title'=>$rule['title'],
                        'file'=>substr($path, strlen($root) + 1), 'line'=>$lineNo + 1,
                        'evidence'=>substr(trim($line), 0, 300),
                        'why'=>$rule['why'], 'fix'=>$rule['fix']
                    ];
                }
            }
        }
    }
    $summary = ['CRITICO'=>0,'ALTO'=>0,'MEDIO'=>0,'BAIXO'=>0];
    foreach ($findings as $f) $summary[$f['severity']]++;
    return [
        'id'=>date('Ymd-His') . '-' . bin2hex(random_bytes(3)),
        'created_at'=>date(DATE_ATOM), 'scan_root'=>$root,
        'files_scanned'=>$count, 'skipped'=>$skipped,
        'duration_seconds'=>round(microtime(true)-$start, 2),
        'total_findings'=>count($findings), 'summary'=>$summary, 'findings'=>$findings,
        'notice'=>'Análise estática heurística: ocorrências são indícios, não confirmação de exploração. Ausência de achados não prova segurança.'
    ];
}
