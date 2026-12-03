<?php
// ============================================================
// api/config.php — DB config, schema bootstrap, production admin
// No demo seeding. First run creates exactly one admin (env-driven).
// ============================================================
declare(strict_types=1);

// ---- Edit these for your environment (env vars override) ----
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_PORT', getenv('DB_PORT') ?: '3306');
define('DB_NAME', getenv('DB_NAME') ?: 'wallet');
define('DB_USER', getenv('DB_USER') ?: 'root');
define('DB_PASS', getenv('DB_PASS') ?: '');
define('DB_CHARSET', 'utf8mb4');
// -------------------------------------------------------------

// First-run admin bootstrap (only when the users table is empty)
define('ADMIN_MOBILE_DEFAULT', '0100000000');
define('ADMIN_EMAIL_DEFAULT', 'admin@wallet.local');

const DEFAULT_PANEL_PREFS = [
    'home-banner'              => true,
    'home-balance'             => true,
    'home-quick-actions'       => true,
    'home-profile-summary'     => true,
    'home-recent-transactions' => true,
];

// ------------------------------------------------------------
// Platform / wallet config — merged from the legacy front-end
// boot-config files (letup33 index.html / a1a1.php). Served to
// the SPA through action=getPlatformConfig; all values reach the
// client via the API, never hard-coded in JS.
// ------------------------------------------------------------
const PLATFORM_CONFIG = [
    'brand'  => 'Wallet',
    'title'  => 'Wallet',
    'year'   => '2026',
    'signUpMethod' => 'SMSRegister',
    'telegramBotUsername' => '',
    'ticker' => '',
    'wallet' => [
        'currency'     => 'MYR',
        'minDeposit'  => 1.00,
        'minWithdraw' => 25.00,
        'maxWithdraw' => 5000.00,
    ],
    'liveTx' => [
        'maxRows' => 6,
        'sources' => [
            ['mId' => '60979', 'game' => 'SLOT'],
        ],
    ],
    // Canonical action names exposed by api/v1/index.php
    'endpoints' => [
        'login'       => 'api/v1/index.php?action=login',
        'register'    => 'api/v1/index.php?action=register',
        'logout'      => 'api/v1/index.php?action=logout',
        'getMe'       => 'api/v1/index.php?action=getMe',
        'getWallet'   => 'api/v1/index.php?action=getWallet',
        'changeName'  => 'api/v1/index.php?action=changeName',
        'changeEmail' => 'api/v1/index.php?action=changeEmail',
        'changeBank'  => 'api/v1/index.php?action=changeBank',
        'getBank'     => 'api/v1/index.php?action=getBank',
        'liveStat'    => 'api/v1/index.php?action=liveStat',
    ],
];

function db(): PDO {
    static $pdo = null;
    if ($pdo instanceof PDO) return $pdo;
    $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=%s',
        DB_HOST, DB_PORT, DB_NAME, DB_CHARSET);
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ]);
    return $pdo;
}

function ensureSchema(): void {
    static $done = false;
    if ($done) return;
    $done = true;
    $pdo = db();

    $pdo->exec("CREATE TABLE IF NOT EXISTS users (
        id VARCHAR(64) PRIMARY KEY,
        name VARCHAR(120) NOT NULL,
        mobile VARCHAR(32) NOT NULL UNIQUE,
        email VARCHAR(190) NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        bank_name VARCHAR(120) NOT NULL DEFAULT '',
        bank_account_number VARCHAR(64) NOT NULL DEFAULT '',
        role ENUM('user','admin') NOT NULL DEFAULT 'user',
        status ENUM('active','frozen') NOT NULL DEFAULT 'active',
        panel_prefs JSON NULL,
        created_at BIGINT NOT NULL,
        KEY idx_users_email (email)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    // Guarded unique email index (older tables may pre-date it)
    try {
        $pdo->exec("CREATE UNIQUE INDEX uq_users_email ON users (email)");
    } catch (Throwable $e) { /* index already exists */ }

    $pdo->exec("CREATE TABLE IF NOT EXISTS wallets (
        user_id VARCHAR(64) PRIMARY KEY,
        balance DECIMAL(14,2) NOT NULL DEFAULT 0,
        currency VARCHAR(8) NOT NULL DEFAULT 'MYR',
        CONSTRAINT fk_wallet_user FOREIGN KEY (user_id)
            REFERENCES users(id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    $pdo->exec("CREATE TABLE IF NOT EXISTS transactions (
        id VARCHAR(64) PRIMARY KEY,
        user_id VARCHAR(64) NOT NULL,
        type ENUM('credit','debit') NOT NULL,
        amount DECIMAL(14,2) NOT NULL,
        note VARCHAR(255) NOT NULL DEFAULT '',
        balance_after DECIMAL(14,2) NOT NULL,
        by_admin_id VARCHAR(64) NULL,
        created_at BIGINT NOT NULL,
        KEY idx_tx_user (user_id, created_at),
        KEY idx_tx_admin (by_admin_id),
        CONSTRAINT fk_tx_user FOREIGN KEY (user_id)
            REFERENCES users(id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    $pdo->exec("CREATE TABLE IF NOT EXISTS sessions (
        token VARCHAR(128) PRIMARY KEY,
        user_id VARCHAR(64) NOT NULL,
        created_at BIGINT NOT NULL,
        CONSTRAINT fk_sess_user FOREIGN KEY (user_id)
            REFERENCES users(id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
}

function now_ms(): int { return (int) round(microtime(true) * 1000); }

// ------------------------------------------------------------
// First-run production admin. Runs ONLY when users table empty.
// Credentials come from ADMIN_MOBILE / ADMIN_EMAIL / ADMIN_PASSWORD
// env vars; a random password is generated and logged if unset.
// ------------------------------------------------------------
function bootstrapAdmin(): void {
    $pdo = db();
    $count = (int) $pdo->query("SELECT COUNT(*) FROM users")->fetchColumn();
    if ($count > 0) return;

    $mobile = getenv('ADMIN_MOBILE') ?: ADMIN_MOBILE_DEFAULT;
    $email  = strtolower(getenv('ADMIN_EMAIL') ?: ADMIN_EMAIL_DEFAULT);
    $envPw  = getenv('ADMIN_PASSWORD');
    $password = ($envPw !== false && $envPw !== '') ? $envPw : bin2hex(random_bytes(9));

    if ($envPw === false || $envPw === '') {
        error_log("[wallet] bootstrap admin mobile={$mobile} password={$password} "
            . "(set ADMIN_PASSWORD env var before first deploy)");
    }

    $now    = now_ms();
    $adminId = 'u_admin';
    $prefs  = json_encode(DEFAULT_PANEL_PREFS);

    $pdo->prepare("
        INSERT INTO users
          (id, name, mobile, email, password_hash, bank_name, bank_account_number,
           role, status, panel_prefs, created_at)
        VALUES (?, ?, ?, ?, ?, '', '', 'admin', 'active', ?, ?)
    ")->execute([$adminId, 'System Admin', $mobile, $email,
        password_hash($password, PASSWORD_DEFAULT), $prefs, $now]);

    $pdo->prepare("INSERT INTO wallets (user_id, balance, currency) VALUES (?, 0, 'MYR')")
        ->execute([$adminId]);
}
