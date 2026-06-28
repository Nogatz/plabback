<?php

declare(strict_types=1);

require_once __DIR__ . '/../../../api-router.php';

$method = $_SERVER['REQUEST_METHOD'];
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$uri = rtrim($uri, '/') ?: '/';

if ($method === 'OPTIONS') {
    http_response_code(204);
    exit;
}

if ($uri !== '/api/auth/login') {
    require_once __DIR__ . '/../index.php';
    return;
}

if ($method === 'POST') {
    handle_login();
}

header('Allow: POST, OPTIONS');
json_response([
    'success' => false,
    'error' => 'Método não permitido para /api/auth/login',
    'allowed_methods' => ['POST', 'OPTIONS'],
    'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
], 405);
