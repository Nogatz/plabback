<?php

declare(strict_types=1);

require_once __DIR__ . '/../../api-router.php';
send_cors_headers();

// Parse request for /api/entry
$method = $_SERVER['REQUEST_METHOD'];
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$uri = rtrim($uri, '/') ?: '/';

if ($method === 'OPTIONS') {
    http_response_code(204);
    exit;
}

require_auth();

// Only handle /api/entry* at this level
if (!str_starts_with($uri, '/api/entry')) {
    require_once __DIR__ . '/../../index.php';
    return;
}

// Rota: GET /api/entry/types
if ($uri === '/api/entry/types' && $method === 'GET') {
    handle_list_entry_types();
}

// Rota: GET /api/entry/subtypes
if ($uri === '/api/entry/subtypes' && $method === 'GET') {
    handle_list_entry_subtypes();
}

// Rota: POST /api/entry (criar entry)
if ($uri === '/api/entry' && $method === 'POST') {
    handle_create_entry();
}

// Rota: GET /api/entry (listar entries)
if ($uri === '/api/entry' && $method === 'GET') {
    handle_list_entries();
}

// Método não permitido
header('Allow: GET, POST, OPTIONS');
json_response([
    'success' => false,
    'error' => 'Rota ou método não permitido para /api/entry',
    'allowed_routes' => [
        'GET /api/entry',
        'POST /api/entry',
        'GET /api/entry/types',
        'GET /api/entry/subtypes',
    ],
    'allowed_methods' => ['GET', 'POST', 'OPTIONS'],
    'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
], 405);
