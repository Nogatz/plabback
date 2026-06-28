<?php

declare(strict_types=1);

require_once __DIR__ . '/api-router.php';

// ─── CORS ─────────────────────────────────────────────────────────────────────
send_cors_headers();

// Parse request
$method = $_SERVER['REQUEST_METHOD'];
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$uri = rtrim($uri, '/') ?: '/';

if ($method === 'OPTIONS') {
    http_response_code(204);
    exit;
}

if (str_starts_with($uri, '/api/entry')) {
    $entryRouterPath = __DIR__ . '/api/entry/index.php';

    if (is_file($entryRouterPath)) {
        require_once $entryRouterPath;
        return;
    }

    if ($method === 'POST') {
        require_auth();
        handle_create_entry();
    }

    if ($method === 'GET') {
        require_auth();
        handle_list_entries();
    }

    header('Allow: GET, POST, OPTIONS');
    json_response([
        'success' => false,
        'error' => 'Método não permitido para /api/entry',
        'allowed_methods' => ['GET', 'POST', 'OPTIONS'],
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ], 405);
}

if ($uri === '/api/auth' || $uri === '/api/auth/login' || $uri === '/api/auth/register') {
    $authRouterPath = __DIR__ . '/api/auth/index.php';

    if (is_file($authRouterPath)) {
        require_once $authRouterPath;
        return;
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
                'POST /api/auth/register' => 'Criação de usuário',
            ],
            'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
        ]);
    }

    json_response([
        'success' => false,
        'error' => 'Rota não encontrada em /api/auth',
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ], 404);
}

if (preg_match('#^/api/entry/(\d+)$#', $uri, $matches) && $method === 'DELETE') {
    require_auth();
    handle_delete_entry((int)$matches[1]);
}

if (preg_match('#^/api/entry/(\d+)$#', $uri, $matches) && $method === 'DELETE') {
    require_auth();
    handle_delete_entry((int)$matches[1]);
}

if (preg_match('#^/api/fileByID/(\d+)$#', $uri, $matches) && $method === 'GET') {
    require_auth();
    handle_get_file_by_id((int)$matches[1]);
}

if (!($uri === '/api/auth/login' && $method === 'POST')) {
    require_auth();
}

// Rota: GET /
if ($uri === '/' && $method === 'GET') {
    json_response([
        'success' => true,
        'message' => 'API PatientLab - PHP Puro',
        'version' => '1.0.0',
        'endpoints' => [
            'POST /api/auth/login' => 'Login e geração de token',
            'GET /api/entry' => 'Entry route information',
            'POST /api/entry' => 'Create entry with one file',
            'DELETE /api/entry/{id}' => 'Soft delete entry (sets deleted_at)',
            'GET /api/fileByID/{id}' => 'Get file details by id',
            'GET /api/echo/{text}' => 'Echo endpoint',
            'GET /api/patients' => 'List all patients',
            'GET /api/patients/{id}' => 'Get patient details',
        ],
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ]);
}

// Rota: GET /api
if ($uri === '/api' && $method === 'GET') {
    json_response([
        'success' => true,
        'message' => 'API PatientLab - endpoints disponíveis',
        'version' => '1.0.0',
        'endpoints' => [
            'POST /api/auth/login' => 'Login e geração de token',
            'GET /api/entry' => 'Entry route information',
            'POST /api/entry' => 'Create entry with one file',
            'DELETE /api/entry/{id}' => 'Soft delete entry (sets deleted_at)',
            'GET /api/fileByID/{id}' => 'Get file details by id',
            'GET /api/echo/{text}' => 'Echo endpoint',
            'GET /api/patients' => 'List all patients',
            'GET /api/patients/{id}' => 'Get patient details',
        ],
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ]);
}

// Rota: GET /api/echo/{text}
if (preg_match('#^/api/echo/(.+)$#', $uri, $matches) && $method === 'GET') {
    handle_echo($matches[1]);
}

// Rota: GET /api/patients (listar todos)
if ($uri === '/api/patients' && $method === 'GET') {
    handle_patients_list();
}

// Rota: GET /api/patients/{id} (detalhes)
if (preg_match('#^/api/patients/(\d+)$#', $uri, $matches) && $method === 'GET') {
    handle_patient_detail((int)$matches[1]);
}

// Rota não encontrada
http_response_code(404);
json_response([
    'success' => false,
    'error' => 'Rota não encontrada',
    'method' => $method,
    'uri' => $uri,
    'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
], 404);
