<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/PdpaLedgerService.php';

use App\ConsentAction;
use App\DsarRequestType;
use App\PdpaLedgerService;

/**
 * @param array<string, mixed> $payload
 */
function respondJson(int $statusCode, array $payload): never
{
    http_response_code($statusCode);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store');

    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    exit;
}

/**
 * @return array<string, mixed>
 */
function readJsonBody(): array
{
    $raw = file_get_contents('php://input');
    if ($raw === false || trim($raw) === '') {
        throw new InvalidArgumentException('Request JSON body cannot be empty.');
    }

    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        throw new InvalidArgumentException('Malformed JSON payload.');
    }

    return $decoded;
}

$pepperKey = getenv('PDPA_PEPPER_KEY');
if (!is_string($pepperKey) || strlen(trim($pepperKey)) < 16) {
    respondJson(500, [
        'error' => 'Server configuration error: export PDPA_PEPPER_KEY (min 16 chars) before starting API.',
    ]);
}

$dbPath = getenv('PDPA_DB_PATH');
if (!is_string($dbPath) || trim($dbPath) === '') {
    $dbPath = dirname(__DIR__) . '/storage/pdpa_ledger.sqlite';
}

try {
    $service = new PdpaLedgerService($dbPath, $pepperKey);
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

    if ($method === 'GET' && $path === '/health') {
        $integrity = $service->verifyLedgerIntegrity();
        respondJson(200, [
            'status' => $integrity['valid'] ? 'ok' : 'tamper_detected',
            'php_version' => PHP_VERSION,
            'ledger_rows' => $integrity['checked_rows'],
            'chain_valid' => $integrity['valid'],
        ]);
    }

    if ($path === '/api/consents') {
        if ($method === 'POST') {
            $body = readJsonBody();
            $subject = (string) ($body['subject_identifier'] ?? '');
            $purpose = (string) ($body['purpose_code'] ?? '');
            $actionRaw = strtoupper(trim((string) ($body['action'] ?? '')));
            $version = (string) ($body['policy_version'] ?? 'v1.0');

            $action = ConsentAction::tryFrom($actionRaw);
            if ($action === null) {
                throw new InvalidArgumentException("action must be 'GRANTED' or 'WITHDRAWN'.");
            }

            $record = $service->recordConsent($subject, $purpose, $action, $version);
            respondJson(201, ['status' => 'recorded', 'entry' => $record]);
        }

        if ($method === 'GET') {
            $subject = (string) ($_GET['subject'] ?? '');
            $state = $service->getSubjectConsentState($subject);
            respondJson(200, $state);
        }

        respondJson(405, ['error' => 'Method not allowed for /api/consents']);
    }

    if ($method === 'GET' && $path === '/api/audit/verify') {
        $report = $service->verifyLedgerIntegrity();
        respondJson($report['valid'] ? 200 : 409, $report);
    }

    if ($path === '/api/dsar') {
        if ($method === 'POST') {
            $body = readJsonBody();
            $subject = (string) ($body['subject_identifier'] ?? '');
            $typeRaw = strtoupper(trim((string) ($body['request_type'] ?? '')));

            $reqType = DsarRequestType::tryFrom($typeRaw);
            if ($reqType === null) {
                throw new InvalidArgumentException(
                    "request_type must be ACCESS, ERASURE, PORTABILITY, or OBJECTION."
                );
            }

            $ticket = $service->createDsarRequest($subject, $reqType);
            respondJson(201, ['status' => 'opened', 'dsar_ticket' => $ticket]);
        }

        if ($method === 'GET') {
            $statusFilter = isset($_GET['status']) ? (string) $_GET['status'] : null;
            $tickets = $service->listDsarRequests($statusFilter);
            respondJson(200, ['count' => count($tickets), 'tickets' => $tickets]);
        }

        respondJson(405, ['error' => 'Method not allowed for /api/dsar']);
    }

    respondJson(404, ['error' => "Endpoint not found: {$path}"]);
} catch (InvalidArgumentException $e) {
    respondJson(400, ['error' => $e->getMessage()]);
} catch (Throwable $e) {
    respondJson(500, ['error' => 'Internal server error', 'detail' => $e->getMessage()]);
}
