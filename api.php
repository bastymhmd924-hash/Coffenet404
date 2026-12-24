<?php
declare(strict_types=1);
require __DIR__ . '/config.php';

ini_set('display_errors', '0');
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function out(array $data, int $code = 200): void {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}
function fail(string $msg, int $code = 400): void { out(['error' => $msg], $code); }

set_exception_handler(function (Throwable $e) {
    error_log((string)$e);
    fail('خطای سرور. کمی بعد دوباره امتحان کنید.', 500);
});

// پایگاه داده بیرون از پوشهٔ عمومی سایت ساخته می‌شود؛ اگر نشد، در پوشهٔ data با دسترسی بسته
function data_dir(): string {
    $root = rtrim((string)($_SERVER['DOCUMENT_ROOT'] ?? ''), '/');
    if ($root !== '') {
        $dir = dirname($root) . '/404_data_' . substr(md5(__DIR__), 0, 8);
        if ((is_dir($dir) || @mkdir($dir, 0700)) && is_writable($dir)) return $dir;
    }
    $dir = __DIR__ . '/data';
    if (!is_dir($dir)) mkdir($dir, 0700);
    if (!is_file("$dir/.htaccess")) file_put_contents("$dir/.htaccess", "Require all denied\n");
    if (!is_file("$dir/index.html")) file_put_contents("$dir/index.html", '');
    return $dir;
}

$dir = data_dir();
$db = new PDO('sqlite:' . $dir . '/db_' . substr(md5(__DIR__ . 'db'), 0, 16) . '.sqlite');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
$db->exec('PRAGMA busy_timeout = 5000');
$db->exec('CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, phone TEXT UNIQUE NOT NULL, first TEXT NOT NULL, last TEXT NOT NULL, pass TEXT NOT NULL, created INTEGER NOT NULL)');
$db->exec('CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL DEFAULT \'pending\', created INTEGER NOT NULL)');
$db->exec('CREATE TABLE IF NOT EXISTS hits(k TEXT NOT NULL, at INTEGER NOT NULL)');

function q(string $sql, array $args = []): PDOStatement {
    global $db;
    $s = $db->prepare($sql);
    $s->execute($args);
    return $s;
}

// محدودیت تعداد تلاش
function limit(string $key, int $max, int $seconds): void {
    q('DELETE FROM hits WHERE at < ?', [time() - 86400]);
    if ((int)q('SELECT COUNT(*) FROM hits WHERE k = ? AND at > ?', [$key, time() - $seconds])->fetchColumn() >= $max)
        fail('تعداد تلاش زیاد شد. کمی بعد دوباره امتحان کنید.', 429);
    q('INSERT INTO hits VALUES(?, ?)', [$key, time()]);
}

function digits(string $s): string {
    return strtr($s, ['۰'=>'0','۱'=>'1','۲'=>'2','۳'=>'3','۴'=>'4','۵'=>'5','۶'=>'6','۷'=>'7','۸'=>'8','۹'=>'9',
                      '٠'=>'0','١'=>'1','٢'=>'2','٣'=>'3','٤'=>'4','٥'=>'5','٦'=>'6','٧'=>'7','٨'=>'8','٩'=>'9']);
}

$in = [];
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // فقط درخواست‌های خود سایت پذیرفته می‌شود
    if (($_SERVER['HTTP_X_APP'] ?? '') !== '404') fail('درخواست نامعتبر', 403);
    $in = json_decode((string)file_get_contents('php://input', false, null, 0, 20000), true) ?: [];
}
function field(string $name, int $min, int $max, string $label): string {
    global $in;
    $v = trim(is_string($in[$name] ?? null) ? $in[$name] : '');
    $n = mb_strlen($v);
    if ($n < $min || $n > $max) fail("$label را درست وارد کنید.");
    return $v;
}
function phone_field(): string {
    $p = preg_replace('/[\s\-]/', '', digits(field('phone', 10, 20, 'شماره تلفن')));
    $p = preg_replace('/^(\+98|0098)/', '0', $p);
    if (!preg_match('/^09\d{9}$/', $p)) fail('شماره موبایل باید مثل 09123456789 باشد.');
    return $p;
}

$secure = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
$sessions = "$dir/sessions";
if (!is_dir($sessions)) mkdir($sessions, 0700);
session_save_path($sessions);
ini_set('session.gc_maxlifetime', '2592000');
ini_set('session.gc_probability', '1');
ini_set('session.gc_divisor', '100');
ini_set('session.use_strict_mode', '1');
session_name('s404');
session_set_cookie_params(['lifetime' => 2592000, 'path' => '/', 'httponly' => true, 'samesite' => 'Lax', 'secure' => $secure]);
session_start();

// اگر رمز عوض شود، ورودهای قبلی باطل می‌شوند
function me(): ?array {
    if (!empty($_SESSION['master'])) {
        if (MASTER_PASSWORD !== '' && hash_equals(hash('sha256', MASTER_PASSWORD), $_SESSION['mark'] ?? ''))
            return ['master' => true, 'first' => 'مدیر', 'last' => '', 'phone' => MASTER_PHONE];
    } elseif (!empty($_SESSION['uid'])) {
        $u = q('SELECT id, phone, first, last, pass FROM users WHERE id = ?', [$_SESSION['uid']])->fetch();
        if ($u && hash_equals(hash('sha256', $u['pass']), $_SESSION['mark'] ?? '')) {
            unset($u['pass']);
            return $u + ['master' => false];
        }
    }
    return null;
}
function need_user(): array { $u = me(); if (!$u || $u['master']) fail('اول وارد حساب خود شوید.', 401); return $u; }
function need_master(): void { $u = me(); if (!$u || !$u['master']) fail('فقط مدیر اجازه دارد.', 403); }
function sign_in(array $data): void { session_regenerate_id(true); $_SESSION = $data; }

$action = (string)($_GET['a'] ?? '');
$ip = $_SERVER['REMOTE_ADDR'] ?? '';
if ($action !== 'me' && $action !== 'list' && $action !== 'customers' && $_SERVER['REQUEST_METHOD'] !== 'POST') fail('روش نادرست', 405);

switch ($action) {
    case 'me':
        out(['user' => me()]);

    case 'register':
        limit("reg:$ip", 10, 3600);
        $first = field('first', 2, 40, 'نام');
        $last  = field('last', 2, 40, 'نام خانوادگی');
        $phone = phone_field();
        $pass  = digits(field('password', 6, 72, 'رمز (حداقل ۶ کاراکتر)'));
        if ($phone === MASTER_PHONE || q('SELECT 1 FROM users WHERE phone = ?', [$phone])->fetch())
            fail('با این شماره قبلاً حساب ساخته شده است.');
        $hash = password_hash($pass, PASSWORD_DEFAULT);
        q('INSERT INTO users(phone, first, last, pass, created) VALUES(?,?,?,?,?)', [$phone, $first, $last, $hash, time()]);
        sign_in(['uid' => (int)$db->lastInsertId(), 'mark' => hash('sha256', $hash)]);
        out(['user' => me()]);

    case 'login':
        $phone = phone_field();
        $pass = field('password', 1, 200, 'رمز');
        limit("login:$ip", 30, 900);
        limit("login:$ip:$phone", 7, 900);
        if ($phone === MASTER_PHONE) {
            if (strlen(MASTER_PASSWORD) >= 8 && hash_equals(MASTER_PASSWORD, $pass)) {
                sign_in(['master' => true, 'mark' => hash('sha256', MASTER_PASSWORD)]);
                out(['user' => me()]);
            }
        } else {
            $u = q('SELECT id, pass FROM users WHERE phone = ?', [$phone])->fetch();
            if ($u && password_verify(digits($pass), $u['pass'])) {
                sign_in(['uid' => (int)$u['id'], 'mark' => hash('sha256', $u['pass'])]);
                out(['user' => me()]);
            }
        }
        fail('شماره یا رمز اشتباه است.', 401);

    case 'logout':
        $_SESSION = [];
        session_destroy();
        out(['ok' => true]);

    case 'add':
        $u = need_user();
        $title = field('title', 2, 100, 'عنوان پروژه');
        $body  = field('body', 0, 2000, 'توضیحات');
        if ((int)q('SELECT COUNT(*) FROM projects WHERE user_id = ? AND status = \'pending\'', [$u['id']])->fetchColumn() >= 10)
            fail('۱۰ پروژهٔ در انتظار دارید. صبر کنید تا بررسی شوند.');
        q('INSERT INTO projects(user_id, title, body, created) VALUES(?,?,?,?)', [$u['id'], $title, $body, time()]);
        out(['ok' => true]);

    case 'list':
        $u = me();
        if (!$u) fail('اول وارد شوید.', 401);
        if ($u['master'])
            out(['projects' => q('SELECT p.id, p.title, p.body, p.status, p.created, u.first, u.last, u.phone FROM projects p JOIN users u ON u.id = p.user_id ORDER BY (p.status = \'pending\') DESC, p.id DESC')->fetchAll()]);
        out(['projects' => q('SELECT id, title, body, status, created FROM projects WHERE user_id = ? ORDER BY id DESC', [$u['id']])->fetchAll()]);

    case 'status':
        need_master();
        $status = (string)($in['status'] ?? '');
        if (!in_array($status, ['pending', 'accepted', 'rejected', 'done'], true)) fail('وضعیت نادرست');
        q('UPDATE projects SET status = ? WHERE id = ?', [$status, (int)($in['id'] ?? 0)]);
        out(['ok' => true]);

    case 'customers':
        need_master();
        out(['customers' => q('SELECT id, first, last, phone FROM users ORDER BY id DESC')->fetchAll()]);

    case 'reset':
        need_master();
        $pass = digits(field('password', 6, 72, 'رمز (حداقل ۶ کاراکتر)'));
        q('UPDATE users SET pass = ? WHERE id = ?', [password_hash($pass, PASSWORD_DEFAULT), (int)($in['id'] ?? 0)]);
        out(['ok' => true]);

    default:
        fail('پیدا نشد', 404);
}
