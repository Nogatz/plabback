<?php

declare(strict_types=1);

// ============================================================================
// API PATIENTLAB - Router HTTP Handler
// ============================================================================

// Configurações
define('DB_HOST', getenv('DB_HOST') ?: 'localhost');
define('DB_PORT', (int)(getenv('DB_PORT') ?: 3306));
define('DB_USER', getenv('DB_USER') ?: 'u259818844_plab');
define('DB_PASS', getenv('DB_PASS') ?: 'y3EJTcS&P7');
define('DB_NAME', getenv('DB_NAME') ?: 'u259818844_plab');
define('APP_DEBUG', (getenv('APP_DEBUG') ?: '1') === '1');
define('JWT_SECRET', getenv('JWT_SECRET') ?: 'change-this-secret-in-production');
define('JWT_ISSUER', getenv('JWT_ISSUER') ?: 'patientlab-api');
define('JWT_TTL_SECONDS', (int)(getenv('JWT_TTL_SECONDS') ?: 3600));

// ============================================================================
// FUNÇÕES AUXILIARES
// ============================================================================

/**
 * Retorna JSON com headers apropriados
 */
function send_cors_headers(): void {
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization, Accept, Origin, X-Requested-With');
    header('Access-Control-Max-Age: 86400');
    header('Vary: Origin');
}

function json_response(array $data, int $status = 200): void {
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    send_cors_headers();
    
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

/**
 * Conecta ao banco de dados
 */
function get_db_connection(): ?mysqli {
    try {
        $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME, DB_PORT);
        $conn->set_charset('utf8mb4');
        
        if ($conn->connect_error) {
            error_log('MySQL connection error: ' . $conn->connect_error);
            return null;
        }
        
        return $conn;
    } catch (Exception $e) {
        error_log('Database connection exception: ' . $e->getMessage());
        return null;
    }
}

/**
 * Retorna erro JSON
 */
function error_response(string $message, int $status = 400): void {
    json_response([
        'success' => false,
        'error' => $message,
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ], $status);
}

/**
 * Extrai parâmetros da URL
 */
function get_url_param(string $param, mixed $default = null): mixed {
    return $_GET[$param] ?? $default;
}

function resolve_table_name(mysqli $conn, array $candidates): ?string {
    foreach ($candidates as $tableName) {
        $escaped = $conn->real_escape_string($tableName);
        $result = $conn->query("SHOW TABLES LIKE '{$escaped}'");

        if ($result instanceof mysqli_result && $result->num_rows > 0) {
            $result->free();
            return $tableName;
        }

        if ($result instanceof mysqli_result) {
            $result->free();
        }
    }

    return null;
}

function get_table_columns(mysqli $conn, string $tableName): array {
    $columns = [];
    $safeTable = str_replace('`', '``', $tableName);
    $result = $conn->query("SHOW COLUMNS FROM `{$safeTable}`");

    if (!$result instanceof mysqli_result) {
        return $columns;
    }

    while ($row = $result->fetch_assoc()) {
        $fieldName = isset($row['Field']) ? (string)$row['Field'] : '';

        if ($fieldName !== '') {
            $columns[strtolower($fieldName)] = $fieldName;
        }
    }

    $result->free();

    return $columns;
}

function find_column(array $columns, array $candidates): ?string {
    foreach ($candidates as $candidate) {
        $key = strtolower($candidate);

        if (isset($columns[$key])) {
            return $columns[$key];
        }
    }

    return null;
}

/**
 * Lê JSON do body da requisição
 */
function get_json_body(): array {
    $rawBody = file_get_contents('php://input');

    if (!$rawBody) {
        return [];
    }

    $payload = json_decode($rawBody, true);

    if (!is_array($payload)) {
        error_response('Body JSON inválido', 422);
    }

    return $payload;
}

function base64url_encode(string $value): string {
    return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
}

function base64url_decode(string $value): string|false {
    $padding = strlen($value) % 4;

    if ($padding > 0) {
        $value .= str_repeat('=', 4 - $padding);
    }

    return base64_decode(strtr($value, '-_', '+/'));
}

function generate_jwt_token(array $payload): string {
    $header = ['alg' => 'HS256', 'typ' => 'JWT'];
    $headerEncoded = base64url_encode(json_encode($header, JSON_UNESCAPED_UNICODE));
    $payloadEncoded = base64url_encode(json_encode($payload, JSON_UNESCAPED_UNICODE));
    $signature = hash_hmac('sha256', $headerEncoded . '.' . $payloadEncoded, JWT_SECRET, true);
    $signatureEncoded = base64url_encode($signature);

    return $headerEncoded . '.' . $payloadEncoded . '.' . $signatureEncoded;
}

function get_bearer_token(): ?string {
    $authorizationHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['Authorization'] ?? null;

    if (!$authorizationHeader && function_exists('apache_request_headers')) {
        $headers = apache_request_headers();
        $authorizationHeader = $headers['Authorization'] ?? $headers['authorization'] ?? null;
    }

    if (!$authorizationHeader) {
        return null;
    }

    if (!preg_match('/^Bearer\s+(.+)$/i', $authorizationHeader, $matches)) {
        return null;
    }

    return trim($matches[1]);
}

function validate_jwt_token(string $token): array {
    $parts = explode('.', $token);

    if (count($parts) !== 3) {
        return ['valid' => false, 'error' => 'Formato de token inválido'];
    }

    [$headerEncoded, $payloadEncoded, $signatureProvided] = $parts;

    $headerJson = base64url_decode($headerEncoded);
    $payloadJson = base64url_decode($payloadEncoded);

    if ($headerJson === false || $payloadJson === false) {
        return ['valid' => false, 'error' => 'Token malformado'];
    }

    $header = json_decode($headerJson, true);
    $payload = json_decode($payloadJson, true);

    if (!is_array($header) || !is_array($payload)) {
        return ['valid' => false, 'error' => 'Token JSON inválido'];
    }

    $algorithm = $header['alg'] ?? '';
    if ($algorithm !== 'HS256') {
        return ['valid' => false, 'error' => 'Algoritmo de token inválido'];
    }

    $expectedSignatureRaw = hash_hmac('sha256', $headerEncoded . '.' . $payloadEncoded, JWT_SECRET, true);
    $expectedSignature = base64url_encode($expectedSignatureRaw);

    if (!hash_equals($expectedSignature, $signatureProvided)) {
        return ['valid' => false, 'error' => 'Assinatura do token inválida'];
    }

    $issuer = (string)($payload['iss'] ?? '');
    if ($issuer !== JWT_ISSUER) {
        return ['valid' => false, 'error' => 'Issuer do token inválido'];
    }

    $expiration = isset($payload['exp']) ? (int)$payload['exp'] : 0;
    if ($expiration <= 0 || time() >= $expiration) {
        return ['valid' => false, 'error' => 'Token expirado'];
    }

    return ['valid' => true, 'payload' => $payload];
}

function require_auth(): array {
    $token = get_bearer_token();

    if (!$token) {
        json_response([
            'success' => false,
            'error' => 'Token ausente. Use Authorization: Bearer <token>',
            'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
        ], 401);
    }

    $validation = validate_jwt_token($token);

    if (!($validation['valid'] ?? false)) {
        json_response([
            'success' => false,
            'error' => 'Token inválido',
            'reason' => $validation['error'] ?? 'Falha na validação do token',
            'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
        ], 401);
    }

    return $validation['payload'];
}

// ============================================================================
// ROTINAS DE NEGÓCIO
// ============================================================================

/**
 * Echo endpoint
 */
function handle_echo(string $text): void {
    json_response([
        'success' => true,
        'text' => urldecode($text),
        'length' => strlen($text),
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ]);
}

/**
 * Listar pacientes
 */
function handle_patients_list(): void {
    $conn = get_db_connection();
    
    if (!$conn) {
        error_response('Erro ao conectar ao banco de dados', 500);
    }
    
    $page = max(1, (int)get_url_param('page', 1));
    $limit = min(100, (int)get_url_param('limit', 10));
    $offset = ($page - 1) * $limit;
    
    $query = "SELECT id, firstName, lastName, dateOfBirth, externalUniqueId FROM patients LIMIT ? OFFSET ?";
    $stmt = $conn->prepare($query);
    
    if (!$stmt) {
        error_response('Erro ao preparar query: ' . $conn->error, 500);
    }
    
    $stmt->bind_param('ii', $limit, $offset);
    $stmt->execute();
    $result = $stmt->get_result();
    
    $patients = [];
    while ($row = $result->fetch_assoc()) {
        $patients[] = $row;
    }
    
    $stmt->close();
    $conn->close();
    
    json_response([
        'success' => true,
        'data' => $patients,
        'pagination' => [
            'page' => $page,
            'limit' => $limit,
            'total' => count($patients),
        ],
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ]);
}

/**
 * Detalhes de um paciente
 */
function handle_patient_detail(int $patient_id): void {
    $conn = get_db_connection();
    
    if (!$conn) {
        error_response('Erro ao conectar ao banco de dados', 500);
    }
    
    $query = "SELECT * FROM patients WHERE id = ? LIMIT 1";
    $stmt = $conn->prepare($query);
    
    if (!$stmt) {
        error_response('Erro ao preparar query: ' . $conn->error, 500);
    }
    
    $stmt->bind_param('i', $patient_id);
    $stmt->execute();
    $result = $stmt->get_result();
    
    if ($result->num_rows === 0) {
        $stmt->close();
        $conn->close();
        error_response('Paciente não encontrado', 404);
    }
    
    $patient = $result->fetch_assoc();
    $stmt->close();
    $conn->close();
    
    json_response([
        'success' => true,
        'data' => $patient,
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ]);
}

/**
 * Criar entry com 1 tipo, 1 subtipo e 1 arquivo
 */
function handle_create_entry(): void {
    $payload = get_json_body();

    $userId = isset($payload['user_id']) ? (int)$payload['user_id'] : 0;
    $entryTypeId = isset($payload['entry_type_id']) ? (int)$payload['entry_type_id'] : 0;
    $entrySubtypeId = isset($payload['entry_subtype_id']) ? (int)$payload['entry_subtype_id'] : 0;
    $title = trim((string)($payload['title'] ?? ''));
    $description = isset($payload['description']) ? trim((string)$payload['description']) : null;
    $fileName = trim((string)($payload['file_name'] ?? ''));
    $fileBase64 = trim((string)($payload['file_base64'] ?? ''));
    $mimeType = isset($payload['mime_type']) ? trim((string)$payload['mime_type']) : null;

    if ($userId <= 0) {
        error_response('user_id é obrigatório', 422);
    }

    if ($entryTypeId <= 0) {
        error_response('entry_type_id é obrigatório', 422);
    }

    if ($entrySubtypeId <= 0) {
        error_response('entry_subtype_id é obrigatório', 422);
    }

    if ($title === '') {
        error_response('title é obrigatório', 422);
    }

    if ($fileName === '' || $fileBase64 === '') {
        error_response('file_name e file_base64 são obrigatórios', 422);
    }

    if (base64_decode($fileBase64, true) === false) {
        error_response('file_base64 inválido', 422);
    }

    $conn = get_db_connection();

    if (!$conn) {
        error_response('Erro ao conectar ao banco de dados', 500);
    }

    try {
        $conn->begin_transaction();

        $entriesTable = resolve_table_name($conn, ['entries', 'Entry']);
        $filesTable = resolve_table_name($conn, ['files', 'File']);
        $entryTypesTable = resolve_table_name($conn, ['entry_types', 'EntryType']);
        $entrySubtypesTable = resolve_table_name($conn, ['entry_subtypes', 'EntrySubType']);
        $entryTypeSubtypesTable = resolve_table_name($conn, ['entry_type_subtypes', 'EntryTypeSubtypes']);

        if (!$entriesTable || !$filesTable || !$entryTypesTable || !$entrySubtypesTable) {
            throw new RuntimeException('Tabelas obrigatórias não encontradas (entries/files/entry_types/entry_subtypes)');
        }

        if ($entryTypeSubtypesTable) {
            $entryTypeSubtypesColumns = get_table_columns($conn, $entryTypeSubtypesTable);
            $relationTypeColumn = find_column($entryTypeSubtypesColumns, ['entry_type_id']);
            $relationSubtypeColumn = find_column($entryTypeSubtypesColumns, ['entry_subtype_id']);
            $simpleIdColumn = find_column($entryTypeSubtypesColumns, ['id']);

            if ($relationTypeColumn && $relationSubtypeColumn) {
                $checkTypeSubtypeSql = "SELECT 1 FROM `{$entryTypeSubtypesTable}` WHERE `{$relationTypeColumn}` = ? AND `{$relationSubtypeColumn}` = ? LIMIT 1";
                $checkTypeSubtypeStmt = $conn->prepare($checkTypeSubtypeSql);

                if (!$checkTypeSubtypeStmt) {
                    throw new RuntimeException('Erro ao validar combinação de tipo/subtipo: ' . $conn->error);
                }

                $checkTypeSubtypeStmt->bind_param('ii', $entryTypeId, $entrySubtypeId);
                $checkTypeSubtypeStmt->execute();
                $typeSubtypeResult = $checkTypeSubtypeStmt->get_result();
                $isAllowedCombination = $typeSubtypeResult->num_rows > 0;
                $checkTypeSubtypeStmt->close();

                if (!$isAllowedCombination) {
                    $conn->rollback();
                    error_response('Combinação entry_type_id e entry_subtype_id não permitida', 422);
                }
            } elseif ($simpleIdColumn) {
                $checkSubtypeSql = "SELECT 1 FROM `{$entryTypeSubtypesTable}` WHERE `{$simpleIdColumn}` = ? LIMIT 1";
                $checkSubtypeStmt = $conn->prepare($checkSubtypeSql);

                if (!$checkSubtypeStmt) {
                    throw new RuntimeException('Erro ao validar subtipo: ' . $conn->error);
                }

                $checkSubtypeStmt->bind_param('i', $entrySubtypeId);
                $checkSubtypeStmt->execute();
                $subtypeResult = $checkSubtypeStmt->get_result();
                $isValidSubtype = $subtypeResult->num_rows > 0;
                $checkSubtypeStmt->close();

                if (!$isValidSubtype) {
                    $conn->rollback();
                    error_response('entry_subtype_id inválido', 422);
                }
            }
        }

        $filesColumns = get_table_columns($conn, $filesTable);
        $fileNameColumn = find_column($filesColumns, ['file_name', 'name']);
        $fileBase64Column = find_column($filesColumns, ['content_base64', 'base64']);
        $fileMimeTypeColumn = find_column($filesColumns, ['mime_type']);
        $fileCreatedAtColumn = find_column($filesColumns, ['created_at', 'createdate']);

        if (!$fileNameColumn || !$fileBase64Column) {
            throw new RuntimeException('Tabela de arquivos sem colunas esperadas para nome/base64');
        }

        $fileInsertColumns = ["`{$fileNameColumn}`", "`{$fileBase64Column}`"];
        $fileInsertValues = ['?', '?'];
        $fileTypes = 'ss';
        $fileParams = [$fileName, $fileBase64];

        if ($fileMimeTypeColumn) {
            $fileInsertColumns[] = "`{$fileMimeTypeColumn}`";
            $fileInsertValues[] = '?';
            $fileTypes .= 's';
            $fileParams[] = $mimeType;
        }

        if ($fileCreatedAtColumn) {
            $fileInsertColumns[] = "`{$fileCreatedAtColumn}`";
            $fileInsertValues[] = 'NOW()';
        }

        $insertFileSql = "INSERT INTO `{$filesTable}` (" . implode(', ', $fileInsertColumns) . ") VALUES (" . implode(', ', $fileInsertValues) . ')';
        $insertFileStmt = $conn->prepare($insertFileSql);

        if (!$insertFileStmt) {
            throw new RuntimeException('Erro ao inserir arquivo: ' . $conn->error);
        }

        $insertFileStmt->bind_param($fileTypes, ...$fileParams);
        $insertFileStmt->execute();
        $fileId = (int)$conn->insert_id;
        $insertFileStmt->close();

        $entriesColumns = get_table_columns($conn, $entriesTable);
        $entryUserColumn = find_column($entriesColumns, ['user_id', 'idUser']);
        $entryTypeColumn = find_column($entriesColumns, ['entry_type_id', 'idEntryType']);
        $entrySubtypeColumn = find_column($entriesColumns, ['entry_subtype_id', 'idEntrySubType']);
        $entryFileColumn = find_column($entriesColumns, ['file_id', 'idFile']);
        $entryTitleColumn = find_column($entriesColumns, ['title']);
        $entryDescriptionColumn = find_column($entriesColumns, ['description']);
        $entryCreatedAtColumn = find_column($entriesColumns, ['created_at', 'createdate']);
        $entryUpdatedAtColumn = find_column($entriesColumns, ['updated_at', 'updatedDate']);

        if (!$entryUserColumn || !$entryTypeColumn || !$entrySubtypeColumn || !$entryFileColumn || !$entryTitleColumn) {
            throw new RuntimeException('Tabela entries sem colunas esperadas para criação da entry');
        }

        $entryInsertColumns = [
            "`{$entryUserColumn}`",
            "`{$entryTypeColumn}`",
            "`{$entrySubtypeColumn}`",
            "`{$entryFileColumn}`",
            "`{$entryTitleColumn}`",
        ];
        $entryInsertValues = ['?', '?', '?', '?', '?'];
        $entryTypes = 'iiiis';
        $entryParams = [$userId, $entryTypeId, $entrySubtypeId, $fileId, $title];

        if ($entryDescriptionColumn) {
            $entryInsertColumns[] = "`{$entryDescriptionColumn}`";
            $entryInsertValues[] = '?';
            $entryTypes .= 's';
            $entryParams[] = $description;
        }

        if ($entryCreatedAtColumn) {
            $entryInsertColumns[] = "`{$entryCreatedAtColumn}`";
            $entryInsertValues[] = 'NOW()';
        }

        if ($entryUpdatedAtColumn) {
            $entryInsertColumns[] = "`{$entryUpdatedAtColumn}`";
            $entryInsertValues[] = 'NOW()';
        }

        $insertEntrySql = "INSERT INTO `{$entriesTable}` (" . implode(', ', $entryInsertColumns) . ") VALUES (" . implode(', ', $entryInsertValues) . ')';
        $insertEntryStmt = $conn->prepare($insertEntrySql);

        if (!$insertEntryStmt) {
            throw new RuntimeException('Erro ao inserir entry: ' . $conn->error);
        }

        $insertEntryStmt->bind_param($entryTypes, ...$entryParams);
        $insertEntryStmt->execute();
        $entryId = (int)$conn->insert_id;
        $insertEntryStmt->close();

        $conn->commit();
        $conn->close();

        json_response([
            'success' => true,
            'message' => 'Entry criado com sucesso',
            'data' => [
                'entry_id' => $entryId,
                'file_id' => $fileId,
                'user_id' => $userId,
                'entry_type_id' => $entryTypeId,
                'entry_subtype_id' => $entrySubtypeId,
                'title' => $title,
            ],
            'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
        ], 201);
    } catch (Throwable $throwable) {
        $conn->rollback();
        error_log('Create entry error: ' . $throwable->getMessage());
        $conn->close();

        $errorMessage = $throwable->getMessage();
        $lowerErrorMessage = strtolower($errorMessage);

        if (str_contains($lowerErrorMessage, 'foreign key constraint fails')) {
            if (str_contains($lowerErrorMessage, 'fk_entries_user')) {
                error_response('user_id não existe em users', 422);
            }

            if (str_contains($lowerErrorMessage, 'fk_entries_type_subtype')) {
                error_response('combinação entry_type_id e entry_subtype_id inválida', 422);
            }

            if (str_contains($lowerErrorMessage, 'fk_entries_file')) {
                error_response('erro de vínculo com file_id', 422);
            }
        }

        $response = [
            'success' => false,
            'error' => 'Erro interno ao criar entry',
            'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
        ];

        if (APP_DEBUG) {
            $response['debug'] = $throwable->getMessage();
        }

        json_response($response, 500);
    }
}

/**
 * Listar entries com paginação
 */
function handle_list_entries(): void {
    $conn = get_db_connection();

    if (!$conn) {
        error_response('Erro ao conectar ao banco de dados', 500);
    }

    $page = max(1, (int)get_url_param('page', 1));
    $limit = min(100, (int)get_url_param('limit', 10));
    $offset = ($page - 1) * $limit;
    $userId = isset($_GET['user_id']) ? (int)$_GET['user_id'] : null;

    $entriesTable = resolve_table_name($conn, ['entries', 'Entry']);
    $filesTable = resolve_table_name($conn, ['files', 'File']);
    $entryTypesTable = resolve_table_name($conn, ['entry_types', 'EntryType']);
    $entrySubtypesTable = resolve_table_name($conn, ['entry_subtypes', 'EntrySubType']);

    if (!$entriesTable || !$filesTable) {
        error_response('Tabelas obrigatórias não encontradas', 500);
    }

    $entriesColumns = get_table_columns($conn, $entriesTable);
    $entryIdColumn = find_column($entriesColumns, ['id']);
    $entryUserColumn = find_column($entriesColumns, ['user_id', 'idUser']);
    $entryTypeColumn = find_column($entriesColumns, ['entry_type_id', 'idEntryType']);
    $entrySubtypeColumn = find_column($entriesColumns, ['entry_subtype_id', 'idEntrySubType']);
    $entryFileColumn = find_column($entriesColumns, ['file_id', 'idFile']);
    $entryTitleColumn = find_column($entriesColumns, ['title']);
    $entryDescriptionColumn = find_column($entriesColumns, ['description']);
    $entryCreatedAtColumn = find_column($entriesColumns, ['created_at', 'createdate']);
    $entryUpdatedAtColumn = find_column($entriesColumns, ['updated_at', 'updatedDate']);

    if (!$entryIdColumn || !$entryUserColumn || !$entryTypeColumn || !$entrySubtypeColumn || !$entryTitleColumn) {
        error_response('Tabela entries sem colunas esperadas', 500);
    }

    $filesColumns = get_table_columns($conn, $filesTable);
    $fileNameColumn = find_column($filesColumns, ['file_name', 'name']);
    $fileMimeTypeColumn = find_column($filesColumns, ['mime_type']);

    $selectColumns = [
        "e.`{$entryIdColumn}` AS id",
        "e.`{$entryUserColumn}` AS user_id",
        "e.`{$entryTypeColumn}` AS entry_type_id",
        "e.`{$entrySubtypeColumn}` AS entry_subtype_id",
        "e.`{$entryTitleColumn}` AS title",
    ];

    if ($entryDescriptionColumn) {
        $selectColumns[] = "e.`{$entryDescriptionColumn}` AS description";
    }

    if ($entryCreatedAtColumn) {
        $selectColumns[] = "e.`{$entryCreatedAtColumn}` AS created_at";
    }

    if ($entryUpdatedAtColumn) {
        $selectColumns[] = "e.`{$entryUpdatedAtColumn}` AS updated_at";
    }

    if ($fileNameColumn) {
        $selectColumns[] = "f.`{$fileNameColumn}` AS file_name";
    }

    if ($fileMimeTypeColumn) {
        $selectColumns[] = "f.`{$fileMimeTypeColumn}` AS mime_type";
    }

    if ($entryFileColumn) {
        $selectColumns[] = "e.`{$entryFileColumn}` AS file_id";
    }

    $entryFileJoinColumn = $entryFileColumn ? "e.`{$entryFileColumn}`" : 'e.file_id';
    $fileJoinColumn = 'f.id';

    $query = "SELECT " . implode(', ', $selectColumns) . " FROM `{$entriesTable}` e LEFT JOIN `{$filesTable}` f ON {$entryFileJoinColumn} = {$fileJoinColumn} WHERE e.`deleted_at` IS NULL";

    if ($userId) {
        $query .= " AND e.`{$entryUserColumn}` = ?";
    }

    $query .= " ORDER BY e.`{$entryIdColumn}` DESC LIMIT ? OFFSET ?";

    $stmt = $conn->prepare($query);

    if (!$stmt) {
        error_response('Erro ao preparar query: ' . $conn->error, 500);
    }

    if ($userId) {
        $stmt->bind_param('iii', $userId, $limit, $offset);
    } else {
        $stmt->bind_param('ii', $limit, $offset);
    }

    $stmt->execute();
    $result = $stmt->get_result();

    $entries = [];
    while ($row = $result->fetch_assoc()) {
        $entries[] = $row;
    }

    $stmt->close();
    $conn->close();

    json_response([
        'success' => true,
        'data' => $entries,
        'pagination' => [
            'page' => $page,
            'limit' => $limit,
            'total' => count($entries),
        ],
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ]);
}

/**
 * Soft delete entry (set deleted_at to NOW())
 */
function handle_delete_entry(int $entry_id): void {
    if ($entry_id <= 0) {
        error_response('entry_id deve ser maior que zero', 422);
    }

    $conn = get_db_connection();

    if (!$conn) {
        error_response('Erro ao conectar ao banco de dados', 500);
    }

    $entriesTable = resolve_table_name($conn, ['entries', 'Entry']);

    if (!$entriesTable) {
        $conn->close();
        error_response('Tabela entries não encontrada', 500);
    }

    $entriesColumns = get_table_columns($conn, $entriesTable);
    $entryIdColumn = find_column($entriesColumns, ['id']);
    $deletedAtColumn = find_column($entriesColumns, ['deleted_at', 'deletedDate']);

    if (!$entryIdColumn) {
        $conn->close();
        error_response('Coluna id não encontrada em entries', 500);
    }

    if (!$deletedAtColumn) {
        $conn->close();
        error_response('Coluna deleted_at não encontrada em entries', 500);
    }

    $query = "UPDATE `{$entriesTable}` SET `{$deletedAtColumn}` = NOW() WHERE `{$entryIdColumn}` = ?";
    $stmt = $conn->prepare($query);

    if (!$stmt) {
        $conn->close();
        error_response('Erro ao preparar query: ' . $conn->error, 500);
    }

    $stmt->bind_param('i', $entry_id);
    $stmt->execute();

    if ($stmt->affected_rows === 0) {
        $stmt->close();
        $conn->close();
        error_response('Entry não encontrada ou já foi deletada', 404);
    }

    $stmt->close();
    $conn->close();

    json_response([
        'success' => true,
        'message' => 'Entry deletada com sucesso',
        'entry_id' => $entry_id,
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ]);
}

/**
 * Buscar arquivo por ID
 */
function handle_get_file_by_id(int $file_id): void {
    if ($file_id <= 0) {
        error_response('file_id deve ser maior que zero', 422);
    }

    $conn = get_db_connection();

    if (!$conn) {
        error_response('Erro ao conectar ao banco de dados', 500);
    }

    $filesTable = resolve_table_name($conn, ['files', 'File']);

    if (!$filesTable) {
        $conn->close();
        error_response('Tabela de arquivos não encontrada', 500);
    }

    $filesColumns = get_table_columns($conn, $filesTable);
    $fileIdColumn = find_column($filesColumns, ['id']);
    $fileNameColumn = find_column($filesColumns, ['file_name', 'name']);
    $fileBase64Column = find_column($filesColumns, ['content_base64', 'base64']);
    $fileMimeTypeColumn = find_column($filesColumns, ['mime_type']);
    $fileCreatedAtColumn = find_column($filesColumns, ['created_at', 'createdate']);

    if (!$fileIdColumn || !$fileNameColumn) {
        $conn->close();
        error_response('Tabela files sem colunas esperadas', 500);
    }

    $selectColumns = [
        "`{$fileIdColumn}` AS file_id",
        "`{$fileNameColumn}` AS file_name",
    ];

    if ($fileBase64Column) {
        $selectColumns[] = "`{$fileBase64Column}` AS file_base64";
    }

    if ($fileMimeTypeColumn) {
        $selectColumns[] = "`{$fileMimeTypeColumn}` AS mime_type";
    }

    if ($fileCreatedAtColumn) {
        $selectColumns[] = "`{$fileCreatedAtColumn}` AS created_at";
    }

    $query = "SELECT " . implode(', ', $selectColumns) . " FROM `{$filesTable}` WHERE `{$fileIdColumn}` = ? LIMIT 1";
    $stmt = $conn->prepare($query);

    if (!$stmt) {
        $conn->close();
        error_response('Erro ao preparar busca do arquivo: ' . $conn->error, 500);
    }

    $stmt->bind_param('i', $file_id);
    $stmt->execute();
    $result = $stmt->get_result();

    if (!$result instanceof mysqli_result || $result->num_rows === 0) {
        $stmt->close();
        $conn->close();
        error_response('Arquivo não encontrado', 404);
    }

    $file = $result->fetch_assoc();

    $stmt->close();
    $conn->close();

    json_response([
        'success' => true,
        'data' => $file,
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ]);
}

/**
 * Listar tipos de entry
 */
function handle_list_entry_types(): void {
    $conn = get_db_connection();

    if (!$conn) {
        error_response('Erro ao conectar ao banco de dados', 500);
    }

    $entryTypesTable = resolve_table_name($conn, ['entry_types', 'EntryType']);

    if (!$entryTypesTable) {
        $conn->close();
        error_response('Tabela de tipos de entry não encontrada', 500);
    }

    $typeColumns = get_table_columns($conn, $entryTypesTable);
    $typeIdColumn = find_column($typeColumns, ['id']);
    $typeNameColumn = find_column($typeColumns, ['name', 'title', 'label']);
    $typeDescriptionColumn = find_column($typeColumns, ['description']);

    if (!$typeIdColumn) {
        $conn->close();
        error_response('Tabela entry_types sem coluna id', 500);
    }

    $selectColumns = [
        "`{$typeIdColumn}` AS id",
    ];

    if ($typeNameColumn) {
        $selectColumns[] = "`{$typeNameColumn}` AS name";
    }

    if ($typeDescriptionColumn) {
        $selectColumns[] = "`{$typeDescriptionColumn}` AS description";
    }

    $query = "SELECT " . implode(', ', $selectColumns) . " FROM `{$entryTypesTable}` ORDER BY `{$typeIdColumn}` ASC";
    $result = $conn->query($query);

    if (!$result instanceof mysqli_result) {
        $conn->close();
        error_response('Erro ao buscar tipos de entry: ' . $conn->error, 500);
    }

    $typeList = [];

    while ($row = $result->fetch_assoc()) {
        $typeList[] = $row;
    }

    $result->free();
    $conn->close();

    json_response([
        'success' => true,
        'data' => $typeList,
        'total' => count($typeList),
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ]);
}

/**
 * Listar subtipos de entry
 */
function handle_list_entry_subtypes(): void {
    $conn = get_db_connection();

    if (!$conn) {
        error_response('Erro ao conectar ao banco de dados', 500);
    }

    $entrySubtypesTable = resolve_table_name($conn, ['entry_subtypes', 'EntrySubType']);
    $entryTypeSubtypesTable = resolve_table_name($conn, ['entry_type_subtypes', 'EntryTypeSubtypes']);

    if (!$entrySubtypesTable) {
        $conn->close();
        error_response('Tabela de subtipos de entry não encontrada', 500);
    }

    $typeIdFilter = isset($_GET['entry_type_id']) ? (int)$_GET['entry_type_id'] : null;

    if ($typeIdFilter !== null && $typeIdFilter <= 0) {
        $conn->close();
        error_response('entry_type_id deve ser maior que zero', 422);
    }

    $subtypeColumns = get_table_columns($conn, $entrySubtypesTable);
    $subtypeIdColumn = find_column($subtypeColumns, ['id']);
    $subtypeNameColumn = find_column($subtypeColumns, ['name', 'title', 'label']);
    $subtypeDescriptionColumn = find_column($subtypeColumns, ['description']);
    $subtypeTypeIdColumn = find_column($subtypeColumns, ['entry_type_id', 'idEntryType']);

    if (!$subtypeIdColumn) {
        $conn->close();
        error_response('Tabela entry_subtypes sem coluna id', 500);
    }

    $selectColumns = [
        "s.`{$subtypeIdColumn}` AS id",
    ];

    if ($subtypeNameColumn) {
        $selectColumns[] = "s.`{$subtypeNameColumn}` AS name";
    }

    if ($subtypeDescriptionColumn) {
        $selectColumns[] = "s.`{$subtypeDescriptionColumn}` AS description";
    }

    if ($subtypeTypeIdColumn) {
        $selectColumns[] = "s.`{$subtypeTypeIdColumn}` AS entry_type_id";
    }

    $query = "SELECT DISTINCT " . implode(', ', $selectColumns) . " FROM `{$entrySubtypesTable}` s";
    $whereParts = [];
    $bindTypes = '';
    $bindParams = [];

    if ($typeIdFilter !== null) {
        if ($subtypeTypeIdColumn) {
            $whereParts[] = "s.`{$subtypeTypeIdColumn}` = ?";
            $bindTypes .= 'i';
            $bindParams[] = $typeIdFilter;
        } elseif ($entryTypeSubtypesTable) {
            $relationColumns = get_table_columns($conn, $entryTypeSubtypesTable);
            $relationTypeColumn = find_column($relationColumns, ['entry_type_id']);
            $relationSubtypeColumn = find_column($relationColumns, ['entry_subtype_id']);

            if (!$relationTypeColumn || !$relationSubtypeColumn) {
                $conn->close();
                error_response('Não foi possível aplicar filtro por entry_type_id nesta estrutura de banco', 422);
            }

            $query .= " INNER JOIN `{$entryTypeSubtypesTable}` ets ON ets.`{$relationSubtypeColumn}` = s.`{$subtypeIdColumn}`";
            $whereParts[] = "ets.`{$relationTypeColumn}` = ?";
            $bindTypes .= 'i';
            $bindParams[] = $typeIdFilter;
        } else {
            $conn->close();
            error_response('Filtro por entry_type_id não suportado nesta estrutura de banco', 422);
        }
    }

    if (count($whereParts) > 0) {
        $query .= ' WHERE ' . implode(' AND ', $whereParts);
    }

    $query .= " ORDER BY s.`{$subtypeIdColumn}` ASC";

    if ($bindTypes !== '') {
        $stmt = $conn->prepare($query);

        if (!$stmt) {
            $conn->close();
            error_response('Erro ao preparar busca de subtipos: ' . $conn->error, 500);
        }

        $stmt->bind_param($bindTypes, ...$bindParams);
        $stmt->execute();
        $result = $stmt->get_result();

        if (!$result instanceof mysqli_result) {
            $stmt->close();
            $conn->close();
            error_response('Erro ao buscar subtipos', 500);
        }

        $subtypeList = [];

        while ($row = $result->fetch_assoc()) {
            $subtypeList[] = $row;
        }

        $stmt->close();
    } else {
        $result = $conn->query($query);

        if (!$result instanceof mysqli_result) {
            $conn->close();
            error_response('Erro ao buscar subtipos de entry: ' . $conn->error, 500);
        }

        $subtypeList = [];

        while ($row = $result->fetch_assoc()) {
            $subtypeList[] = $row;
        }

        $result->free();
    }

    $conn->close();

    json_response([
        'success' => true,
        'data' => $subtypeList,
        'total' => count($subtypeList),
        'filters' => [
            'entry_type_id' => $typeIdFilter,
        ],
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ]);
}

function handle_login(): void {
    $payload = get_json_body();
    $loginInput = trim((string)($payload['username'] ?? $payload['email'] ?? $payload['login'] ?? ''));
    $passwordInput = (string)($payload['password'] ?? '');

    if ($loginInput === '' || $passwordInput === '') {
        error_response('username/email e password são obrigatórios', 422);
    }

    $conn = get_db_connection();

    if (!$conn) {
        error_response('Erro ao conectar ao banco de dados', 500);
    }

    try {
        $usersTable = resolve_table_name($conn, ['users', 'User']);

        if (!$usersTable) {
            throw new RuntimeException('Tabela users não encontrada');
        }

        $userColumns = get_table_columns($conn, $usersTable);
        $idColumn = find_column($userColumns, ['id']);
        $nameColumn = find_column($userColumns, ['name', 'Name']);
        $passwordColumn = find_column($userColumns, ['password_hash', 'password', 'senha']);
        $deletedAtColumn = find_column($userColumns, ['deleted_at', 'deletedDate']);
        $lastLoginAtColumn = find_column($userColumns, ['last_login_at', 'lastLoginAt']);
        $updatedAtColumn = find_column($userColumns, ['updated_at', 'updatedDate']);

        if (!$idColumn || !$passwordColumn) {
            throw new RuntimeException('Colunas obrigatórias de usuário não encontradas (id/password)');
        }

        $identifierColumns = [];
        $possibleIdentifiers = ['email', 'username', 'login', 'name', 'Name'];

        foreach ($possibleIdentifiers as $identifierCandidate) {
            $resolvedColumn = find_column($userColumns, [$identifierCandidate]);

            if ($resolvedColumn && !in_array($resolvedColumn, $identifierColumns, true)) {
                $identifierColumns[] = $resolvedColumn;
            }
        }

        if (count($identifierColumns) === 0) {
            throw new RuntimeException('Nenhuma coluna de identificação encontrada (email/username/login/name)');
        }

        $whereParts = [];
        foreach ($identifierColumns as $identifierColumn) {
            $whereParts[] = "`{$identifierColumn}` = ?";
        }

        $query = "SELECT * FROM `{$usersTable}` WHERE (" . implode(' OR ', $whereParts) . ')';
        if ($deletedAtColumn) {
            $query .= " AND `{$deletedAtColumn}` IS NULL";
        }
        $query .= ' LIMIT 1';

        $stmt = $conn->prepare($query);
        if (!$stmt) {
            throw new RuntimeException('Erro ao preparar login: ' . $conn->error);
        }

        $bindTypes = str_repeat('s', count($identifierColumns));
        $bindValues = array_fill(0, count($identifierColumns), $loginInput);
        $stmt->bind_param($bindTypes, ...$bindValues);
        $stmt->execute();
        $result = $stmt->get_result();
        $user = $result->fetch_assoc();
        $stmt->close();

        if (!$user) {
            $conn->close();
            error_response('Credenciais inválidas', 401);
        }

        $storedPassword = (string)($user[$passwordColumn] ?? '');
        $isHashedPassword = str_starts_with($storedPassword, '$2y$') || str_starts_with($storedPassword, '$argon2');
        $isValidPassword = $isHashedPassword
            ? password_verify($passwordInput, $storedPassword)
            : hash_equals($storedPassword, $passwordInput);

        if (!$isValidPassword) {
            $conn->close();
            error_response('Credenciais inválidas', 401);
        }

        if ($lastLoginAtColumn) {
            $updateSetParts = ["`{$lastLoginAtColumn}` = NOW()"];

            if ($updatedAtColumn) {
                $updateSetParts[] = "`{$updatedAtColumn}` = NOW()";
            }

            $updateLoginQuery = "UPDATE `{$usersTable}` SET " . implode(', ', $updateSetParts) . " WHERE `{$idColumn}` = ? LIMIT 1";
            $updateLoginStmt = $conn->prepare($updateLoginQuery);

            if ($updateLoginStmt) {
                $userIdForUpdate = (string)$user[$idColumn];
                $updateLoginStmt->bind_param('s', $userIdForUpdate);
                $updateLoginStmt->execute();
                $updateLoginStmt->close();
                $user[$lastLoginAtColumn] = (new DateTimeImmutable())->format('Y-m-d H:i:s');
            }
        }

        $issuedAt = time();
        $expiresAt = $issuedAt + JWT_TTL_SECONDS;
        $subject = (string)$user[$idColumn];
        $displayName = $nameColumn ? (string)$user[$nameColumn] : '';

        $tokenPayload = [
            'iss' => JWT_ISSUER,
            'sub' => $subject,
            'name' => $displayName,
            'iat' => $issuedAt,
            'exp' => $expiresAt,
        ];

        $token = generate_jwt_token($tokenPayload);

        unset($user[$passwordColumn]);

        $conn->close();

        json_response([
            'success' => true,
            'message' => 'Login realizado com sucesso',
            'token_type' => 'Bearer',
            'access_token' => $token,
            'expires_in' => JWT_TTL_SECONDS,
            'user' => $user,
            'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
        ]);
    } catch (Throwable $throwable) {
        $conn->close();
        error_log('Login error: ' . $throwable->getMessage());

        $response = [
            'success' => false,
            'error' => 'Erro interno ao fazer login',
            'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
        ];

        if (APP_DEBUG) {
            $response['debug'] = $throwable->getMessage();
        }

        json_response($response, 500);
    }
}

function handle_create_user(): void {
    $payload = get_json_body();
    $name = trim((string)($payload['name'] ?? ''));
    $username = trim((string)($payload['username'] ?? ''));
    $email = trim((string)($payload['email'] ?? ''));
    $password = (string)($payload['password'] ?? '');

    if ($name === '') {
        error_response('name é obrigatório', 422);
    }

    if ($username === '' && $email === '') {
        error_response('username ou email é obrigatório', 422);
    }

    if ($password === '') {
        error_response('password é obrigatório', 422);
    }

    $conn = get_db_connection();

    if (!$conn) {
        error_response('Erro ao conectar ao banco de dados', 500);
    }

    try {
        $usersTable = resolve_table_name($conn, ['users', 'User']);

        if (!$usersTable) {
            throw new RuntimeException('Tabela users não encontrada');
        }

        $userColumns = get_table_columns($conn, $usersTable);
        $idColumn = find_column($userColumns, ['id']);
        $nameColumn = find_column($userColumns, ['name', 'Name']);
        $usernameColumn = find_column($userColumns, ['username', 'login']);
        $emailColumn = find_column($userColumns, ['email']);
        $passwordColumn = find_column($userColumns, ['password_hash', 'password', 'senha']);
        $createdAtColumn = find_column($userColumns, ['created_at', 'createdate']);
        $updatedAtColumn = find_column($userColumns, ['updated_at', 'updatedDate']);

        if (!$nameColumn || !$passwordColumn) {
            throw new RuntimeException('Colunas obrigatórias para criação de usuário não encontradas (name/password)');
        }

        if ($username !== '' && $usernameColumn) {
            $checkUsernameSql = "SELECT 1 FROM `{$usersTable}` WHERE `{$usernameColumn}` = ? LIMIT 1";
            $checkUsernameStmt = $conn->prepare($checkUsernameSql);

            if ($checkUsernameStmt) {
                $checkUsernameStmt->bind_param('s', $username);
                $checkUsernameStmt->execute();
                $usernameResult = $checkUsernameStmt->get_result();
                $existsUsername = $usernameResult->num_rows > 0;
                $checkUsernameStmt->close();

                if ($existsUsername) {
                    error_response('username já existe', 409);
                }
            }
        }

        if ($email !== '' && $emailColumn) {
            $checkEmailSql = "SELECT 1 FROM `{$usersTable}` WHERE `{$emailColumn}` = ? LIMIT 1";
            $checkEmailStmt = $conn->prepare($checkEmailSql);

            if ($checkEmailStmt) {
                $checkEmailStmt->bind_param('s', $email);
                $checkEmailStmt->execute();
                $emailResult = $checkEmailStmt->get_result();
                $existsEmail = $emailResult->num_rows > 0;
                $checkEmailStmt->close();

                if ($existsEmail) {
                    error_response('email já existe', 409);
                }
            }
        }

        $insertColumns = ["`{$nameColumn}`", "`{$passwordColumn}`"];
        $insertValues = ['?', '?'];
        $bindTypes = 'ss';
        $bindParams = [$name, $password];

        if ($usernameColumn && $username !== '') {
            $insertColumns[] = "`{$usernameColumn}`";
            $insertValues[] = '?';
            $bindTypes .= 's';
            $bindParams[] = $username;
        }

        if ($emailColumn && $email !== '') {
            $insertColumns[] = "`{$emailColumn}`";
            $insertValues[] = '?';
            $bindTypes .= 's';
            $bindParams[] = $email;
        }

        if ($createdAtColumn) {
            $insertColumns[] = "`{$createdAtColumn}`";
            $insertValues[] = 'NOW()';
        }

        if ($updatedAtColumn) {
            $insertColumns[] = "`{$updatedAtColumn}`";
            $insertValues[] = 'NOW()';
        }

        $insertSql = "INSERT INTO `{$usersTable}` (" . implode(', ', $insertColumns) . ") VALUES (" . implode(', ', $insertValues) . ')';
        $insertStmt = $conn->prepare($insertSql);

        if (!$insertStmt) {
            throw new RuntimeException('Erro ao inserir usuário: ' . $conn->error);
        }

        $insertStmt->bind_param($bindTypes, ...$bindParams);
        $insertStmt->execute();
        $newUserId = (int)$conn->insert_id;
        $insertStmt->close();

        $selectNewUserSql = "SELECT * FROM `{$usersTable}` WHERE `{$idColumn}` = ? LIMIT 1";
        $selectNewUserStmt = $conn->prepare($selectNewUserSql);

        if (!$selectNewUserStmt) {
            throw new RuntimeException('Erro ao buscar usuário criado: ' . $conn->error);
        }

        $selectNewUserStmt->bind_param('i', $newUserId);
        $selectNewUserStmt->execute();
        $newUserResult = $selectNewUserStmt->get_result();
        $newUser = $newUserResult->fetch_assoc();
        $selectNewUserStmt->close();

        if (is_array($newUser)) {
            unset($newUser[$passwordColumn]);
        }

        $conn->close();

        json_response([
            'success' => true,
            'message' => 'Usuário criado com sucesso',
            'user' => $newUser,
            'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
        ], 201);
    } catch (Throwable $throwable) {
        $conn->close();
        error_log('Create user error: ' . $throwable->getMessage());

        $response = [
            'success' => false,
            'error' => 'Erro interno ao criar usuário',
            'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
        ];

        if (APP_DEBUG) {
            $response['debug'] = $throwable->getMessage();
        }

        json_response($response, 500);
    }
}

