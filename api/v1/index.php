<?php
// ============================================================
// api/v1/index.php — single dispatcher for the whole API
// All front-end (user + admin) communication goes through here.
// Auth: HTTP Bearer token (issued by login / register).
// ============================================================
declare(strict_types=1);

require_once __DIR__ . '/../config.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') {
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization');
    http_response_code(204);
    exit;
}

// ---------- exceptions ----------
class ApiException        extends RuntimeException {}
class ApiAuthException    extends ApiException {}
class ApiForbiddenException extends ApiException {}

// ---------- helpers ----------
function jsonOut($data, int $code = 200): void {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}
function fail(string $msg, int $code = 400): void {
    jsonOut(['error' => $msg], $code);
}
function bearerToken(): ?string {
    $headers = [];
    if (function_exists('getallheaders'))               $headers = getallheaders() ?: [];
    elseif (function_exists('apache_request_headers'))  $headers = apache_request_headers() ?: [];
    foreach ($headers as $k => $v) {
        if (strcasecmp((string)$k, 'Authorization') === 0 && stripos((string)$v, 'Bearer ') === 0) {
            return substr((string)$v, 7);
        }
    }
    foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $k) {
        if (!empty($_SERVER[$k]) && stripos((string)$_SERVER[$k], 'Bearer ') === 0) {
            return substr((string)$_SERVER[$k], 7);
        }
    }
    return null;
}

// ---- auth ----
function requireAuth(?string $token): array {
    if (!$token) throw new ApiAuthException('Not authenticated');
    $pdo = db();
    $stmt = $pdo->prepare("SELECT user_id FROM sessions WHERE token = ?");
    $stmt->execute([$token]);
    $row = $stmt->fetch();
    if (!$row) throw new ApiAuthException('Session expired');
    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->execute([$row['user_id']]);
    $user = $stmt->fetch();
    if (!$user) throw new ApiAuthException('Session expired');
    return $user;
}
function requireAdmin(?string $token): array {
    $u = requireAuth($token);
    if ($u['role'] !== 'admin')    throw new ApiForbiddenException('Admin access required');
    if ($u['status'] !== 'active') throw new ApiForbiddenException('Admin account frozen');
    return $u;
}

// ---- mappers ----
function mapUserRow(array $u, ?float $balance = null): array {
    $out = [
        'id'                => $u['id'],
        'name'              => $u['name'],
        'mobile'            => $u['mobile'],
        'email'             => $u['email'],
        'bankName'          => $u['bank_name'],
        'bankAccountNumber' => $u['bank_account_number'],
        'role'              => $u['role'],
        'status'            => $u['status'],
        'panelPrefs'        => json_decode($u['panel_prefs'] ?? '', true) ?: DEFAULT_PANEL_PREFS,
        'createdAt'         => (int)$u['created_at'],
    ];
    if ($balance !== null) $out['balance'] = $balance;
    return $out;
}
function mapTxRow(array $t, ?string $byAdminName = null): array {
    return [
        'id'           => $t['id'],
        'type'         => $t['type'],
        'amount'       => (float)$t['amount'],
        'note'         => $t['note'],
        'createdAt'    => (int)$t['created_at'],
        'balanceAfter' => (float)$t['balance_after'],
        'byAdminId'    => $t['by_admin_id'] ?: null,
        'byAdminName'  => $byAdminName ?? '-',
    ];
}

// ============================================================
// USER HANDLERS
// ============================================================

function h_register(array $p): array {
    $name     = trim((string)($p['name']     ?? ''));
    $mobile   = trim((string)($p['mobile']   ?? ''));
    $email    = strtolower(trim((string)($p['email'] ?? '')));
    $password = (string)($p['password'] ?? '');

    if ($name === '' || $mobile === '' || $email === '') throw new ApiException('All fields are required');
    if (!filter_var($email, FILTER_VALIDATE_EMAIL))       throw new ApiException('Invalid email format');
    if (!preg_match('/^[0-9+\-\s]{7,20}$/', $mobile))     throw new ApiException('Invalid mobile number');
    if (strlen($password) < 8)                            throw new ApiException('Password must be at least 8 characters');

    $pdo = db();
    $dup = $pdo->prepare("SELECT id FROM users WHERE mobile = ? OR LOWER(email) = ?");
    $dup->execute([$mobile, $email]);
    if ($dup->fetch()) throw new ApiException('Mobile or email already registered');

    $userId = 'u_' . bin2hex(random_bytes(6));
    $now    = now_ms();
    $prefs  = json_encode(DEFAULT_PANEL_PREFS);
    $token  = bin2hex(random_bytes(24));

    $pdo->beginTransaction();
    try {
        $ins = $pdo->prepare("
            INSERT INTO users (id, name, mobile, email, password_hash,
                bank_name, bank_account_number, role, status, panel_prefs, created_at)
            VALUES (?, ?, ?, ?, ?, '', '', 'user', 'active', ?, ?)
        ");
        $ins->execute([$userId, $name, $mobile, $email,
            password_hash($password, PASSWORD_DEFAULT), $prefs, $now]);

        $pdo->prepare("INSERT INTO wallets (user_id, balance, currency) VALUES (?, 0, 'MYR')")
            ->execute([$userId]);

        $pdo->prepare("INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)")
            ->execute([$token, $userId, $now]);

        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }

    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->execute([$userId]);
    return ['token' => $token, 'userId' => $userId, 'user' => mapUserRow($stmt->fetch())];
}

function h_login(array $p): array {
    $identity = trim((string)($p['identity'] ?? ''));
    $password = (string)($p['password'] ?? '');
    if ($identity === '') throw new ApiException('Invalid mobile/email or password');

    $pdo = db();
    $stmt = $pdo->prepare("SELECT * FROM users WHERE mobile = ? OR LOWER(email) = LOWER(?)");
    $stmt->execute([$identity, $identity]);
    $user = $stmt->fetch();

    if (!$user || !password_verify($password, $user['password_hash'])) {
        throw new ApiException('Invalid mobile/email or password');
    }
    if ($user['status'] === 'frozen') throw new ApiForbiddenException('Account is frozen');

    $token = bin2hex(random_bytes(24));
    $pdo->prepare("INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)")
        ->execute([$token, $user['id'], now_ms()]);

    return ['token' => $token, 'userId' => $user['id'], 'user' => mapUserRow($user)];
}

function h_logout(?string $token): array {
    if ($token) {
        db()->prepare("DELETE FROM sessions WHERE token = ?")->execute([$token]);
    }
    return ['ok' => true];
}

function h_getMe(?string $token): array {
    return mapUserRow(requireAuth($token));
}

function h_updateProfile(?string $token, array $p): array {
    $user = requireAuth($token);
    $pdo = db();

    $set = []; $args = [];

    if (array_key_exists('name', $p)) {
        $name = trim((string)$p['name']);
        if ($name === '') throw new ApiException('Name cannot be empty');
        $set[] = 'name = ?';
        $args[] = $name;
    }
    if (array_key_exists('email', $p)) {
        $email = strtolower(trim((string)$p['email']));
        if ($email !== '') {
            if (!filter_var($email, FILTER_VALIDATE_EMAIL)) throw new ApiException('Invalid email format');
            $d = $pdo->prepare("SELECT id FROM users WHERE LOWER(email) = ? AND id != ?");
            $d->execute([$email, $user['id']]);
            if ($d->fetch()) throw new ApiException('Email already in use');
        }
        $set[] = 'email = ?'; $args[] = $email;
    }
    if (array_key_exists('bankName', $p)) {
        $set[] = 'bank_name = ?'; $args[] = trim((string)$p['bankName']);
    }
    if (array_key_exists('bankAccountNumber', $p)) {
        $set[] = 'bank_account_number = ?'; $args[] = preg_replace('/\D/', '', (string)$p['bankAccountNumber']);
    }
    if (array_key_exists('mobile', $p)) {
        $mobile = trim((string)$p['mobile']);
        if ($mobile !== '') {
            if (!preg_match('/^[0-9+\-\s]{7,20}$/', $mobile)) throw new ApiException('Invalid mobile number');
            $d = $pdo->prepare("SELECT id FROM users WHERE mobile = ? AND id != ?");
            $d->execute([$mobile, $user['id']]);
            if ($d->fetch()) throw new ApiException('Mobile already in use');
        }
        $set[] = 'mobile = ?'; $args[] = $mobile;
    }
    if (array_key_exists('newPassword', $p)) {
        if (!password_verify((string)($p['password'] ?? ''), $user['password_hash'])) {
            throw new ApiException('Current password is incorrect');
        }
        $new = (string)$p['newPassword'];
        if (strlen($new) < 8) throw new ApiException('Password must be at least 8 characters');
        $set[] = 'password_hash = ?';
        $args[] = password_hash($new, PASSWORD_DEFAULT);
    }

    if ($set) {
        $args[] = $user['id'];
        $pdo->prepare("UPDATE users SET " . implode(', ', $set) . " WHERE id = ?")->execute($args);
    }
    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->execute([$user['id']]);
    return mapUserRow($stmt->fetch());
}

// Legacy endpoint aliases (merged from front-end boot-config):
// changeName / changeEmail / changeBank / getBank all hit the same backend.
function h_changeName(?string $token, array $p): array {
    return h_updateProfile($token, ['name' => (string)($p['name'] ?? '')]);
}
function h_changeEmail(?string $token, array $p): array {
    return h_updateProfile($token, ['email' => (string)($p['email'] ?? '')]);
}
function h_changeBank(?string $token, array $p): array {
    return h_updateProfile($token, [
        'bankName'          => (string)($p['bankName'] ?? ''),
        'bankAccountNumber' => (string)($p['bankAccountNumber'] ?? ''),
    ]);
}
function h_getBank(?string $token): array {
    $u = requireAuth($token);
    return [
        'bankName'          => $u['bank_name'],
        'bankAccountNumber' => $u['bank_account_number'],
    ];
}

function h_getWallet(?string $token): array {
    $user = requireAuth($token);
    $stmt = db()->prepare("SELECT balance, currency FROM wallets WHERE user_id = ?");
    $stmt->execute([$user['id']]);
    $w = $stmt->fetch();
    return $w
        ? ['balance' => (float)$w['balance'], 'currency' => $w['currency']]
        : ['balance' => 0, 'currency' => 'MYR'];
}

function h_getTransactions(?string $token, array $p): array {
    $user = requireAuth($token);
    $limit = isset($p['limit']) ? max(0, (int)$p['limit']) : 0;
    $sql = "SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC";
    if ($limit > 0) $sql .= " LIMIT " . $limit;
    $stmt = db()->prepare($sql);
    $stmt->execute([$user['id']]);
    return array_map(fn($r) => mapTxRow($r), $stmt->fetchAll());
}

function h_createTransaction(?string $token, array $p): array {
    $user = requireAuth($token);
    if ($user['status'] === 'frozen') throw new ApiForbiddenException('Account is frozen');

    $type   = (string)($p['type'] ?? '');
    $amount = (float)($p['amount'] ?? 0);
    $note   = trim((string)($p['note'] ?? ''));

    if (!in_array($type, ['credit','debit'], true)) throw new ApiException('Invalid transaction type');
    if (!is_finite($amount) || $amount <= 0)        throw new ApiException('Amount must be greater than 0');

    $pdo = db();
    $pdo->beginTransaction();
    try {
        $s = $pdo->prepare("SELECT balance FROM wallets WHERE user_id = ? FOR UPDATE");
        $s->execute([$user['id']]);
        $w = $s->fetch();
        $balance = $w ? (float)$w['balance'] : 0;

        if ($type === 'debit' && round($balance, 2) < round($amount, 2)) {
            throw new ApiException('Insufficient balance');
        }
        $after = round($type === 'credit' ? $balance + $amount : $balance - $amount, 2);
        $pdo->prepare("UPDATE wallets SET balance = ? WHERE user_id = ?")->execute([$after, $user['id']]);

        $txId = 'tx_' . bin2hex(random_bytes(6));
        $now  = now_ms();
        $pdo->prepare("
            INSERT INTO transactions
              (id, user_id, type, amount, note, balance_after, by_admin_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
        ")->execute([$txId, $user['id'], $type, $amount, $note, $after, $now]);

        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }

    return [
        'id' => $txId, 'type' => $type, 'amount' => $amount, 'note' => $note,
        'createdAt' => $now, 'balanceAfter' => $after, 'byAdminId' => null,
    ];
}

function h_getPanelPrefs(?string $token): array {
    $user = requireAuth($token);
    $prefs = json_decode($user['panel_prefs'] ?? '', true) ?: [];
    return array_merge(DEFAULT_PANEL_PREFS, $prefs);
}

function h_setPanelPrefs(?string $token, array $p): array {
    $user = requireAuth($token);
    $current = json_decode($user['panel_prefs'] ?? '', true) ?: [];
    $merged  = array_merge(DEFAULT_PANEL_PREFS, $current, $p);
    db()->prepare("UPDATE users SET panel_prefs = ? WHERE id = ?")
        ->execute([json_encode($merged), $user['id']]);
    return $merged;
}

// ---- public config + live feed (merged from legacy boot-config) ----
function h_getPlatformConfig(): array {
    return PLATFORM_CONFIG;
}

function h_liveStat(): array {
    $max = (int)(PLATFORM_CONFIG['liveTx']['maxRows'] ?? 6);
    $max = max(1, $max);
    $rows = db()->query("
        SELECT t.type, t.amount, t.note, t.created_at, u.mobile
        FROM transactions t
        JOIN users u ON u.id = t.user_id
        ORDER BY t.created_at DESC
        LIMIT {$max}
    ")->fetchAll();

    $out = [];
    foreach ($rows as $r) {
        $digits = preg_replace('/\D/', '', (string)$r['mobile']);
        $masked = strlen($digits) > 4
            ? substr($digits, 0, 2) . '***' . substr($digits, -2)
            : '***';
        $out[] = [
            'type'      => $r['type'] === 'credit' ? 'DEPOSIT' : 'WITHDRAW',
            'user'      => $masked,
            'amount'    => (float)$r['amount'],
            'note'      => $r['note'],
            'game'      => 'SLOT',
            'createdAt' => (int)$r['created_at'],
        ];
    }
    return ['rows' => $out, 'maxRows' => $max];
}

// ============================================================
// ADMIN HANDLERS — every call requires an admin Bearer token
// ============================================================

function h_adminGetAllUsers(?string $token): array {
    requireAdmin($token);
    $rows = db()->query("
        SELECT u.*, COALESCE(w.balance, 0) AS balance
        FROM users u
        LEFT JOIN wallets w ON w.user_id = u.id
        ORDER BY u.created_at ASC
    ")->fetchAll();
    return array_map(fn($r) => mapUserRow($r, (float)$r['balance']), $rows);
}

function h_adminGetAllTransactions(?string $token): array {
    requireAdmin($token);
    $rows = db()->query("
        SELECT t.*, u.name AS user_name, u.mobile AS user_mobile, a.name AS admin_name
        FROM transactions t
        LEFT JOIN users u ON u.id = t.user_id
        LEFT JOIN users a ON a.id = t.by_admin_id
        ORDER BY t.created_at DESC
    ")->fetchAll();
    return array_map(function($r) {
        return [
            'id'           => $r['id'],
            'userId'       => $r['user_id'],
            'userName'     => $r['user_name']   ?? '(tiada)',
            'userMobile'   => $r['user_mobile'] ?? '-',
            'type'         => $r['type'],
            'amount'       => (float)$r['amount'],
            'note'         => $r['note'],
            'balanceAfter' => (float)$r['balance_after'],
            'byAdminId'    => $r['by_admin_id'],
            'byAdminName'  => $r['admin_name'] ?? '-',
            'createdAt'    => (int)$r['created_at'],
        ];
    }, $rows);
}

function admin_money(string $type, array $admin, array $p): array {
    $userId = (string)($p['userId'] ?? '');
    $amount = (float)($p['amount'] ?? 0);
    $defaultNote = $type === 'credit' ? 'Tambah baki oleh admin' : 'Kurang baki oleh admin';
    $note   = trim((string)($p['note'] ?? '')) ?: $defaultNote;

    if (!is_finite($amount) || $amount <= 0) throw new ApiException('Amount must be greater than 0');

    $pdo = db();
    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->execute([$userId]);
    $target = $stmt->fetch();
    if (!$target)                    throw new ApiException('User not found');
    if ($target['role'] === 'admin') throw new ApiForbiddenException("Cannot {$type} admin account");

    $pdo->beginTransaction();
    try {
        $s = $pdo->prepare("SELECT balance FROM wallets WHERE user_id = ? FOR UPDATE");
        $s->execute([$userId]);
        $w = $s->fetch();
        $balance = $w ? (float)$w['balance'] : 0;

        if ($type === 'debit' && round($balance, 2) < round($amount, 2)) {
            throw new ApiException('Insufficient balance');
        }
        $after = round($type === 'credit' ? $balance + $amount : $balance - $amount, 2);
        $pdo->prepare("UPDATE wallets SET balance = ? WHERE user_id = ?")->execute([$after, $userId]);

        $txId = 'tx_' . bin2hex(random_bytes(6));
        $now  = now_ms();
        $pdo->prepare("
            INSERT INTO transactions
              (id, user_id, type, amount, note, balance_after, by_admin_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ")->execute([$txId, $userId, $type, $amount, $note, $after, $admin['id'], $now]);

        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }

    return [
        'user'    => mapUserRow($target, $after),
        'balance' => $after,
        'tx'      => [
            'id' => $txId, 'type' => $type, 'amount' => $amount, 'note' => $note,
            'createdAt' => $now, 'balanceAfter' => $after, 'byAdminId' => $admin['id'],
        ],
    ];
}
function h_adminCredit(?string $t, array $p): array { return admin_money('credit', requireAdmin($t), $p); }
function h_adminDebit (?string $t, array $p): array { return admin_money('debit',  requireAdmin($t), $p); }

function h_adminSetUserStatus(?string $token, array $p): array {
    $admin  = requireAdmin($token);
    $userId = (string)($p['userId'] ?? '');
    $status = (string)($p['status'] ?? '');
    if (!in_array($status, ['active','frozen'], true)) throw new ApiException('Status must be active or frozen');

    $pdo = db();
    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->execute([$userId]);
    $target = $stmt->fetch();
    if (!$target)                       throw new ApiException('User not found');
    if ($target['role'] === 'admin')    throw new ApiForbiddenException('Cannot change admin status');
    if ($target['id'] === $admin['id']) throw new ApiForbiddenException('Cannot change own status');

    $pdo->prepare("UPDATE users SET status = ? WHERE id = ?")->execute([$status, $userId]);
    $target['status'] = $status;
    return mapUserRow($target);
}

function h_adminSetUserProfile(?string $token, array $p): array {
    requireAdmin($token);
    $userId = (string)($p['userId'] ?? '');
    $patch  = $p['patch'] ?? [];
    if (!is_array($patch)) throw new ApiException('Invalid patch');

    $pdo = db();
    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->execute([$userId]);
    $target = $stmt->fetch();
    if (!$target) throw new ApiException('User not found');

    $set = []; $args = [];

    if (array_key_exists('name', $patch)) {
        $name = trim((string)$patch['name']);
        if ($name === '') throw new ApiException('Name cannot be empty');
        $set[] = 'name = ?'; $args[] = $name;
    }
    if (array_key_exists('mobile', $patch)) {
        $mobile = trim((string)$patch['mobile']);
        if (!preg_match('/^[0-9+\-\s]{7,20}$/', $mobile)) throw new ApiException('Invalid mobile number');
        $d = $pdo->prepare("SELECT id FROM users WHERE mobile = ? AND id != ?");
        $d->execute([$mobile, $userId]);
        if ($d->fetch()) throw new ApiException('Mobile already in use');
        $set[] = 'mobile = ?'; $args[] = $mobile;
    }
    if (array_key_exists('email', $patch)) {
        $email = strtolower(trim((string)$patch['email']));
        if ($email !== '') {
            if (!filter_var($email, FILTER_VALIDATE_EMAIL)) throw new ApiException('Invalid email format');
            $d = $pdo->prepare("SELECT id FROM users WHERE LOWER(email) = ? AND id != ?");
            $d->execute([$email, $userId]);
            if ($d->fetch()) throw new ApiException('Email already in use');
        }
        $set[] = 'email = ?'; $args[] = $email;
    }
    if (array_key_exists('password', $patch)) {
        $pw = trim((string)$patch['password']);
        if ($pw !== '') {
            if (strlen($pw) < 8) throw new ApiException('Password must be at least 8 characters');
            $set[] = 'password_hash = ?';
            $args[] = password_hash($pw, PASSWORD_DEFAULT);
        }
    }
    if ($set) {
        $args[] = $userId;
        $pdo->prepare("UPDATE users SET " . implode(', ', $set) . " WHERE id = ?")->execute($args);
    }
    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->execute([$userId]);
    return mapUserRow($stmt->fetch());
}

function h_adminGetUserTransactions(?string $token, array $p): array {
    requireAdmin($token);
    $userId = (string)($p['userId'] ?? '');
    $pdo = db();

    $chk = $pdo->prepare("SELECT id FROM users WHERE id = ?");
    $chk->execute([$userId]);
    if (!$chk->fetch()) throw new ApiException('User not found');

    $stmt = $pdo->prepare("
        SELECT t.*, a.name AS admin_name
        FROM transactions t
        LEFT JOIN users a ON a.id = t.by_admin_id
        WHERE t.user_id = ?
        ORDER BY t.created_at DESC
    ");
    $stmt->execute([$userId]);
    return array_map(fn($r) => mapTxRow($r, $r['admin_name'] ?? '-'), $stmt->fetchAll());
}

// ============================================================
// BOOT + ROUTER
// ============================================================

function h_bootInfo(?string $token): array {
    try {
        $u = requireAuth($token);
        return [
            'loggedIn' => true,
            'user'     => ['id' => $u['id'], 'name' => $u['name'], 'role' => $u['role']],
        ];
    } catch (Throwable $e) {
        return ['loggedIn' => false, 'user' => null];
    }
}

try {
    ensureSchema();
    bootstrapAdmin();
} catch (Throwable $e) {
    error_log('[wallet] DB init: ' . $e->getMessage());
    jsonOut(['error' => 'Database init failed'], 500);
}

$raw     = file_get_contents('php://input') ?: '';
$payload = json_decode($raw, true);
if (!is_array($payload)) $payload = [];

$action = $_GET['action'] ?? ($payload['action'] ?? '');
unset($payload['action']);
$token  = bearerToken();

// Public (GET allowed) vs state-changing (POST only)
$publicActions = ['bootInfo', 'getPlatformConfig', 'liveStat', 'getLiveStat'];
if (!in_array($action, $publicActions, true)
    && ($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    fail('Method not allowed; use POST with a Bearer token', 405);
}

try {
    switch ($action) {
        // ---- public ----
        case 'bootInfo':           jsonOut(h_bootInfo($token)); break;
        case 'getPlatformConfig':  jsonOut(h_getPlatformConfig()); break;
        case 'liveStat':
        case 'getLiveStat':         jsonOut(h_liveStat()); break;

        // ---- auth / user ----
        case 'register':            jsonOut(h_register($payload)); break;
        case 'login':               jsonOut(h_login($payload)); break;
        case 'logout':              jsonOut(h_logout($token)); break;
        case 'getMe':               jsonOut(h_getMe($token)); break;
        case 'updateProfile':       jsonOut(h_updateProfile($token, $payload)); break;
        case 'changeName':          jsonOut(h_changeName($token, $payload)); break;
        case 'changeEmail':         jsonOut(h_changeEmail($token, $payload)); break;
        case 'changeBank':          jsonOut(h_changeBank($token, $payload)); break;
        case 'getBank':             jsonOut(h_getBank($token)); break;
        case 'getWallet':           jsonOut(h_getWallet($token)); break;
        case 'getTransactions':     jsonOut(h_getTransactions($token, $payload)); break;
        case 'createTransaction':    jsonOut(h_createTransaction($token, $payload)); break;
        case 'getPanelPrefs':       jsonOut(h_getPanelPrefs($token)); break;
        case 'setPanelPrefs':       jsonOut(h_setPanelPrefs($token, $payload)); break;

        // ---- admin ----
        case 'adminGetAllUsers':          jsonOut(h_adminGetAllUsers($token)); break;
        case 'adminGetAllTransactions':   jsonOut(h_adminGetAllTransactions($token)); break;
        case 'adminCredit':               jsonOut(h_adminCredit($token, $payload)); break;
        case 'adminDebit':                jsonOut(h_adminDebit($token, $payload)); break;
        case 'adminSetUserStatus':        jsonOut(h_adminSetUserStatus($token, $payload)); break;
        case 'adminSetUserProfile':       jsonOut(h_adminSetUserProfile($token, $payload)); break;
        case 'adminGetUserTransactions':  jsonOut(h_adminGetUserTransactions($token, $payload)); break;

        default:
            fail('Unknown action' . ($action !== '' ? ': ' . $action : ''), 404);
    }
} catch (ApiAuthException $e) {
    fail($e->getMessage(), 401);
} catch (ApiForbiddenException $e) {
    fail($e->getMessage(), 403);
} catch (ApiException $e) {
    fail($e->getMessage(), 400);
} catch (RuntimeException $e) {
    fail($e->getMessage(), 400);
} catch (Throwable $e) {
    error_log('[wallet] ' . $e->getMessage());
    fail('Server error', 500);
}
