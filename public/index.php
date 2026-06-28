<?php

declare(strict_types=1);

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Slim\Factory\AppFactory;

require __DIR__ . '/../vendor/autoload.php';

$app = AppFactory::create();

$app->get('/api/health', function (Request $request, Response $response): Response {
    $payload = [
        'success' => true,
        'message' => 'API Slim funcionando no patient-lab',
        'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
    ];

    $response->getBody()->write(json_encode($payload, JSON_UNESCAPED_UNICODE));

    return $response->withHeader('Content-Type', 'application/json');
});

$app->get('/api/echo/{text}', function (Request $request, Response $response, array $args): Response {
    $payload = [
        'success' => true,
        'text' => $args['text'] ?? '',
    ];

    $response->getBody()->write(json_encode($payload, JSON_UNESCAPED_UNICODE));

    return $response->withHeader('Content-Type', 'application/json');
});

$app->run();
