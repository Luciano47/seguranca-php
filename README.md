# Segurança PHP — PHP Security Scanner 2.0

Painel web de auditoria estática defensiva para projetos PHP em hospedagem própria/autorizada.

## Requisitos
- PHP 8.0+ (recomendado PHP 8.2+)
- Extensões padrão: json, session, SPL; mbstring é recomendada
- Apache com suporte a `.htaccess`, ou configuração equivalente no servidor
- HTTPS habilitado

## Instalação
1. Envie a pasta do projeto para sua hospedagem, preferencialmente fora da raiz pública. Se isso não for possível, mantenha `app/`, `storage/` e `config.php` bloqueados por regras do servidor.
2. Copie `config.example.php` para `config.php`.
3. Gere um hash de senha em um terminal com PHP:
   `php -r "echo password_hash('SENHA_FORTE_AQUI', PASSWORD_DEFAULT), PHP_EOL;"`
4. Cole o hash em `admin_password_hash` no `config.php`.
5. Configure `scan_root` com o caminho absoluto do projeto PHP que você possui ou está autorizado a auditar.
6. Garanta que o PHP tenha permissão de escrita apenas na pasta `storage/`.
7. Acesse `https://seu-dominio/ caminho-do-scanner/` (sem o espaço) e entre com a senha.

## Segurança obrigatória antes de publicar
- Ative HTTPS.
- Restrinja o painel por autenticação adicional, VPN ou allowlist de IP se possível.
- Não deixe `storage/`, `app/` ou `config.php` acessíveis pela web. O `.htaccess` incluído é uma proteção adicional para Apache; configure regras equivalentes em Nginx/LiteSpeed quando necessário.
- Se a hospedagem não permitir bloquear essas pastas, coloque-as fora do document root e ajuste `APP_ROOT`/caminhos com conhecimento do ambiente.
- Não use senha fraca nem compartilhe a URL administrativa.
- Faça backup antes de auditar e revise os relatórios antes de corrigir qualquer código.

## Escopo e funcionamento
- O scanner lê arquivos `.php` no diretório `scan_root` e subpastas.
- Ignora diretórios comuns como `.git`, `vendor`, `node_modules`, `cache` e `tmp`.
- Não executa o código auditado, não envia payloads, não testa serviços externos e não altera os arquivos examinados.
- Os limites de arquivos, tamanho e tempo podem ser ajustados em `config.php` para respeitar a hospedagem.
- Relatórios JSON e eventos de auditoria ficam em `storage/`.

## Limitações
Esta é uma análise estática heurística, não um teste infalível nem uma certificação. Padrões podem gerar falsos positivos e falsos negativos. Ela não confirma explorabilidade, não analisa integralmente fluxo de dados, dependências, JavaScript, configuração do servidor ou banco de dados. Use também revisão manual, atualização de dependências, análise de configuração e testes autorizados em homologação.

## Teste rápido (prova que funciona)
Sem instalar o painel, rode no terminal:
`php testar_scanner.php`
Ele varre a pasta `exemplo/` (um arquivo vulnerável e um seguro) e confere as detecções esperadas. Saída esperada: `OK - todos os testes passaram`.
