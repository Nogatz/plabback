<?php

declare(strict_types=1);

require_once __DIR__ . '/../../api-router.php';
send_cors_headers();

$method = $_SERVER['REQUEST_METHOD'];
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$uri = rtrim($uri, '/') ?: '/';

if ($method === 'OPTIONS') {
    http_response_code(204);
    exit;
}

if ($uri === '/api/auth/login' && $method === 'POST') {
    handle_login();
}

require_auth();

if ($uri === '/api/auth/register' && $method === 'POST') {
    handle_create_user();
}

if ($uri === '/api/auth' && $method === 'GET') {
    json_response([
        'success' => true,
        'message' => 'Auth API',
        'endpoints' => [
            'POST /api/auth/login' => 'Login e geração de token',
            'POST /api/auth/register' => 'Criação de usuário'
        ],
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ]);
}

header('Allow: GET, POST, OPTIONS');
json_response([
    'success' => false,
    'error' => 'Rota não encontrada em /api/auth',
    'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
], 404);
