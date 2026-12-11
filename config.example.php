<?php
// Copie este arquivo para config.php e configure os valores.
return [
    // Gere o hash com: php -r "echo password_hash('SUA_SENHA_FORTE', PASSWORD_DEFAULT), PHP_EOL;"
    'admin_password_hash' => 'COLE_AQUI_O_HASH_GERADO',

    // Diretório EXATO que você tem autorização para auditar.
    // Exemplo: /home/USUARIO/public_html/meusite
    'scan_root' => __DIR__ . '/exemplo', // padrao: pasta de exemplo; troque pelo seu projeto

    // Limites para hospedagem compartilhada.
    'max_files' => 5000,
    'max_file_bytes' => 2 * 1024 * 1024,
    'max_scan_seconds' => 45,
];
