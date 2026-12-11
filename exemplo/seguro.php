<?php
// Exemplo seguro: entrada escapada na saida HTML.
$nome = htmlspecialchars($_GET['nome'] ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
echo $nome;
