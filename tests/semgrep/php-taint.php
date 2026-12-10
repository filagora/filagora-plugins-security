<?php

// The rules are in resources/semgrep/php-taint.yml. `ruleid:` marks the line below it as one that
// must be reported, `ok:` as one that must not.

// ---- SQL ----
function sql_cases($db)
{
    // ruleid: php-taint-sql-injection
    $db->Execute('SELECT * FROM products WHERE id = '.$_GET['id']);

    $id = $_POST['id'];
    // ruleid: php-taint-sql-injection
    $db->Execute("SELECT * FROM products WHERE name = '$id'");

    $q = "DELETE FROM x WHERE a = '".$_REQUEST['a']."'";
    // ruleid: php-taint-sql-injection
    $db->Execute($q);

    // ruleid: php-taint-sql-injection
    mysqli_query($link, 'SELECT 1 WHERE a = '.$_COOKIE['a']);

    // ok: php-taint-sql-injection
    $db->Execute('SELECT * FROM products WHERE id = '.(int) $_GET['id']);

    // ok: php-taint-sql-injection
    $db->Execute('SELECT * FROM products WHERE id = '.intval($_GET['id']));

    // ok: php-taint-sql-injection
    $db->Execute("SELECT * FROM products WHERE name = '".zen_db_input($_GET['name'])."'");

    $sql = 'SELECT * FROM products WHERE id = :id:';
    $sql = $db->bindVars($sql, ':id:', $_GET['id'], 'integer');
    // ok: php-taint-sql-injection
    $db->Execute($sql);

    // ok: php-taint-sql-injection
    $db->Execute('SELECT * FROM products WHERE id = 5');
}

// ---- code execution ----
function code_cases()
{
    // ruleid: php-taint-code-execution
    eval($_POST['code']);

    $c = base64_decode($_REQUEST['c']);
    // ruleid: php-taint-code-execution
    eval($c);

    $fn = $_GET['fn'];
    // ruleid: php-taint-code-execution
    $fn($_GET['arg']);

    // ruleid: php-taint-code-execution
    call_user_func($_GET['callback'], 1);

    // ruleid: php-taint-code-execution
    assert($_POST['x']);

    // ok: php-taint-code-execution
    eval('return 1;');

    $name = 'strlen';
    // ok: php-taint-code-execution
    $name('abc');

    // ok: php-taint-code-execution
    call_user_func('strtoupper', $_GET['value']);
}

// ---- commands ----
function command_cases()
{
    // ruleid: php-taint-command-injection
    system('ls '.$_GET['dir']);

    $host = $_POST['host'];
    // ruleid: php-taint-command-injection
    exec("ping -c1 $host");

    // ruleid: php-taint-command-injection
    shell_exec($_REQUEST['cmd']);

    // ok: php-taint-command-injection
    system('ls '.escapeshellarg($_GET['dir']));

    // ok: php-taint-command-injection
    exec('ping -c1 '.(int) $_POST['count']);

    // ok: php-taint-command-injection
    system('ls /tmp');
}

// ---- includes ----
function include_cases()
{
    // ruleid: php-taint-file-inclusion
    include $_GET['page'].'.php';

    $p = $_POST['module'];
    // ruleid: php-taint-file-inclusion
    require_once $p;

    // ok: php-taint-file-inclusion
    include 'includes/'.basename($_GET['page']).'.php';

    // ok: php-taint-file-inclusion
    include 'includes/header.php';
}

// ---- unserialize ----
function unserialize_cases()
{
    // ruleid: php-taint-unserialize
    unserialize($_COOKIE['state']);

    $s = $_POST['s'];
    // ruleid: php-taint-unserialize
    unserialize(base64_decode($s));

    // ok: php-taint-unserialize
    unserialize($stored_value);
}

// ---- file paths ----
function file_cases()
{
    // ruleid: php-taint-file-path
    file_put_contents('/var/www/'.$_POST['name'], 'x');

    // ruleid: php-taint-file-path
    unlink($_GET['file']);

    // ruleid: php-taint-file-path
    move_uploaded_file($_FILES['f']['tmp_name'], $_POST['dest']);

    // ruleid: php-taint-file-path
    readfile($_GET['path']);

    // ok: php-taint-file-path
    unlink('/tmp/'.basename($_GET['file']));

    // ok: php-taint-file-path
    file_put_contents('/tmp/log.txt', $_POST['message']);

    // ok: php-taint-file-path
    move_uploaded_file($_FILES['f']['tmp_name'], '/uploads/'.md5($_POST['name']));
}

// ---- output ----
function output_cases()
{
    // ruleid: php-taint-output
    echo $_GET['q'];

    $name = $_POST['name'];
    // ruleid: php-taint-output
    echo "Hello $name";

    // ruleid: php-taint-output
    echo $_REQUEST['x'];

    // ok: php-taint-output
    echo htmlspecialchars($_GET['q']);

    // ok: php-taint-output
    echo zen_output_string_protected($_GET['q']);

    // ok: php-taint-output
    echo (int) $_GET['page'];

    // ok: php-taint-output
    echo 'static text';
}

// ---- what is not request data ----
function not_request_data($db, $api)
{
    $row = $db->Execute("SELECT path FROM exports WHERE token = '".zen_db_input($_GET['token'])."'");
    // ok: php-taint-file-path
    readfile($row->fields['path']);

    $reply = $api->voidPayment($_POST['id']);
    // ok: php-taint-sql-injection
    $db->Execute("UPDATE t SET d = '".$reply['date']."'");

    // ok: php-taint-sql-injection
    $db->Execute('SELECT 1 '.zen_build_keyword_where_clause($fields, $_POST['keywords']));

    // The method call is a sanitizer, so the injection in its own argument must still be reported.
    // ruleid: php-taint-sql-injection
    $db->Execute("SELECT 1 WHERE a = '".$_POST['a']."'");
}

function zen_helpers_escape()
{
    // ok: php-taint-output
    echo zen_draw_hidden_field('sort', $_GET['sort']);

    // ok: php-taint-output
    echo zen_draw_input_field('amount', $_POST['amount']);

    // ok: php-taint-output
    echo '<a href="'.zen_href_link($_GET['main_page'], 'action=x').'">go</a>';

    // ruleid: php-taint-output
    echo '<a href="'.$_GET['next'].'">go</a>';
}

function keep_only_safe_characters($db)
{
    $code = preg_replace('/[^0-9a-zA-Z]/', '', $_POST['code']);
    // ok: php-taint-sql-injection
    $db->Execute("SELECT * FROM coupons WHERE code = '".$code."'");

    $token = preg_replace('/[^a-f0-9]/', '', strtolower($_GET['token']));
    // ok: php-taint-sql-injection
    $db->Execute("SELECT * FROM exports WHERE token = '".$token."'");

    // ok: php-taint-file-inclusion
    include 'includes/'.preg_replace('/[^\w-]+/', '', $_GET['page']).'.php';

    // A class that lets quotes, dots or slashes through is not a clean-up.
    $loose = preg_replace('/[^0-9a-zA-Z\'.\/]/', '', $_POST['code']);
    // ruleid: php-taint-sql-injection
    $db->Execute("SELECT * FROM coupons WHERE code = '".$loose."'");

    // Removing one thing is not a clean-up either.
    $some = preg_replace('/script/', '', $_POST['code']);
    // ruleid: php-taint-sql-injection
    $db->Execute("SELECT * FROM coupons WHERE code = '".$some."'");

    // A replacement that is not empty can bring anything back.
    $swapped = preg_replace('/[^0-9a-zA-Z]/', "'", $_POST['code']);
    // ruleid: php-taint-sql-injection
    $db->Execute("SELECT * FROM coupons WHERE code = '".$swapped."'");
}

function ranges_and_hyphens($db)
{
    $hyphen = preg_replace('/[^a-zA-Z0-9_-]/', '', $_GET['slug']);
    // ok: php-taint-sql-injection
    $db->Execute("SELECT * FROM pages WHERE slug = '".$hyphen."'");

    // A-z takes in a backslash and a backtick, so it is not a clean-up.
    $wide = preg_replace('/[^A-z0-9]/', '', $_GET['slug']);
    // ruleid: php-taint-sql-injection
    $db->Execute("SELECT * FROM pages WHERE slug = '".$wide."'");
}
