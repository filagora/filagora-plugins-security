<?php

// The rules are in resources/semgrep/php-security.yml: request data directly in the argument.

// ruleid: php-eval-request-data
eval($_GET['code']);

// ok: php-eval-request-data
eval('return 1;');

// ruleid: php-unserialize-request-data
unserialize($_COOKIE['state']);

// ok: php-unserialize-request-data
unserialize($stored);

// ruleid: php-shell-exec-request-data
system('ls '.$_GET['dir']);

// ok: php-shell-exec-request-data
system('ls /tmp');

// ruleid: php-dynamic-include-request-data
include $_GET['page'];

// ok: php-dynamic-include-request-data
include 'includes/page.php';
