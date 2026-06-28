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

require_auth();

if ($uri !== '/api/auth/register') {
    require_once __DIR__ . '/../index.php';
    return;
}

if ($method === 'POST') {
    handle_create_user();
}

header('Allow: POST, OPTIONS');
json_response([
    'success' => false,
    'error' => 'Método não permitido para /api/auth/register',
    'allowed_methods' => ['POST', 'OPTIONS'],
    'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
], 405);
