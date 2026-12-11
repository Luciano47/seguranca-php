<?php
// Exemplo propositalmente vulneravel, apenas para testar o scanner.
// Nao use este codigo em producao.
eval($_GET['codigo']);
echo $_GET['nome'];
$consulta = "SELECT * FROM usuarios WHERE id=" . $_GET['id'];
$hash = md5($_POST['senha']);
phpinfo();
