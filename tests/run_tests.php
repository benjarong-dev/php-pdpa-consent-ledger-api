<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/PdpaLedgerService.php';

use App\ConsentAction;
use App\DsarRequestType;
use App\PdpaLedgerService;

const TEST_PEPPER = 'unit-test-pdpa-secret-pepper-key-2026';

/**
 * @param callable(PdpaLedgerService, string): void $callback
 */
function runTest(string $name, callable $callback): void
{
    $dbPath = sys_get_temp_dir() . '/pdpa_test_' . bin2hex(random_bytes(6)) . '.sqlite';
    $start = hrtime(true);

    try {
        $service = new PdpaLedgerService($dbPath, TEST_PEPPER);
        $callback($service, $dbPath);
        unset($service);

        $elapsedMs = round((hrtime(true) - $start) / 1_000_000, 2);
        echo "✔ {$name} ({$elapsedMs} ms)\n";
    } finally {
        foreach (['', '-wal', '-shm'] as $suffix) {
            if (is_file($dbPath . $suffix)) {
                @unlink($dbPath . $suffix);
            }
        }
    }
}

function assertSameValue(mixed $expected, mixed $actual, string $message = ''): void
{
    if ($expected !== $actual) {
        $expStr = var_export($expected, true);
        $actStr = var_export($actual, true);
        throw new RuntimeException(
            ($message !== '' ? "{$message}: " : '') . "Expected {$expStr}, got {$actStr}"
        );
    }
}

function assertTrueValue(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException("Assertion failed: {$message}");
    }
}

$total = 0;

// Test 1: HMAC-SHA256 Pseudonymization & Zero Plaintext PII at Rest
$total++;
runTest('HMAC-SHA256 normalizes PII and stores zero plaintext identifiers on disk', function (PdpaLedgerService $svc): void {
    $tokenA = $svc->pseudonymizeSubject('  Somchai.K@Example.co.th ');
    $tokenB = $svc->pseudonymizeSubject('somchai.k@example.co.th');

    assertSameValue(64, strlen($tokenA), 'Digest length');
    assertSameValue($tokenA, $tokenB, 'Normalized identifier digest');

    $svc->recordConsent('somchai.k@example.co.th', 'MARKETING_EMAIL', ConsentAction::GRANTED, 'v1.0');

    $rawJson = json_encode($svc->getPdo()->query('SELECT * FROM consent_ledger')->fetchAll());
    assertTrueValue(
        is_string($rawJson) && !str_contains($rawJson, 'somchai'),
        'Raw SQLite table must never contain plaintext email'
    );
});

// Test 2: Append-Only Consent Lifecycle (Grant -> Withdraw -> Multi-Purpose State)
$total++;
runTest('Append-only ledger resolves latest active consent state per purpose', function (PdpaLedgerService $svc): void {
    $t1 = new DateTimeImmutable('2026-11-26T10:00:00Z');
    $t2 = new DateTimeImmutable('2026-11-26T10:05:00Z');
    $t3 = new DateTimeImmutable('2026-11-26T10:10:00Z');

    $svc->recordConsent('0812345678', 'MARKETING_SMS', ConsentAction::GRANTED, 'v2.0', $t1);
    $svc->recordConsent('0812345678', 'CORE_TELEMETRY', ConsentAction::GRANTED, 'v2.0', $t2);
    $svc->recordConsent('0812345678', 'MARKETING_SMS', ConsentAction::WITHDRAWN, 'v2.1', $t3);

    $state = $svc->getSubjectConsentState('0812345678');
    assertSameValue(3, $state['total_ledger_events'], 'Immutable event count');

    $byPurpose = [];
    foreach ($state['purposes'] as $item) {
        $byPurpose[$item['purpose_code']] = $item;
    }

    assertSameValue(false, $byPurpose['MARKETING_SMS']['active_consent'], 'Withdrawn purpose');
    assertSameValue('v2.1', $byPurpose['MARKETING_SMS']['policy_version'], 'Latest policy version');
    assertSameValue(true, $byPurpose['CORE_TELEMETRY']['active_consent'], 'Granted purpose');
});

// Test 3: Insider SQL UPDATE Tamper Simulation (Flipping WITHDRAWN -> GRANTED)
$total++;
runTest('SHA-256 hash chain pinpoints unauthorized SQL UPDATE row mutation', function (PdpaLedgerService $svc): void {
    $svc->recordConsent('user1@company.th', 'DATA_SHARING', ConsentAction::GRANTED, 'v1.0');
    $svc->recordConsent('user1@company.th', 'DATA_SHARING', ConsentAction::WITHDRAWN, 'v1.0');
    $svc->recordConsent('user2@company.th', 'DATA_SHARING', ConsentAction::GRANTED, 'v1.0');

    $cleanAudit = $svc->verifyLedgerIntegrity();
    assertSameValue(true, $cleanAudit['valid'], 'Untampered chain must pass');
    assertSameValue(3, $cleanAudit['checked_rows'], 'Checked row count');

    // Simulate rogue DBA flipping withdrawn consent at seq=2 back to GRANTED
    $svc->getPdo()->exec("UPDATE consent_ledger SET action = 'GRANTED' WHERE seq = 2");

    $tamperedAudit = $svc->verifyLedgerIntegrity();
    assertSameValue(false, $tamperedAudit['valid'], 'Tampered chain must fail');
    assertSameValue(2, $tamperedAudit['compromised_seq'], 'Must pinpoint exact mutated row seq=2');
});

// Test 4: Audit Log Row Deletion / Sequence Gap Detection
$total++;
runTest('SHA-256 hash chain detects unauthorized SQL DELETE sequence gap', function (PdpaLedgerService $svc): void {
    $svc->recordConsent('a@corp.th', 'NEWSLETTER', ConsentAction::GRANTED, 'v1.0');
    $svc->recordConsent('b@corp.th', 'NEWSLETTER', ConsentAction::WITHDRAWN, 'v1.0');
    $svc->recordConsent('c@corp.th', 'NEWSLETTER', ConsentAction::GRANTED, 'v1.0');

    $svc->getPdo()->exec('DELETE FROM consent_ledger WHERE seq = 2');

    $audit = $svc->verifyLedgerIntegrity();
    assertSameValue(false, $audit['valid'], 'Deleted row chain must fail');
    assertSameValue(2, $audit['compromised_seq'], 'Must flag missing seq=2');
});

// Test 5: Thailand PDPA Statutory 30-Day DSAR SLA & Breach Calculation
$total++;
runTest('DSAR tracker enforces 30-day statutory SLA deadline and breach detection', function (PdpaLedgerService $svc): void {
    $openedAt = new DateTimeImmutable('2026-11-01T08:00:00Z');
    $ticket = $svc->createDsarRequest('citizen-1100400000001', DsarRequestType::ERASURE, $openedAt);

    assertSameValue('2026-12-01T08:00:00Z', $ticket['sla_due_at'], '30-day statutory due date');

    $day20Check = $svc->listDsarRequests('OPEN', new DateTimeImmutable('2026-11-21T08:00:00Z'));
    assertSameValue(10.0, $day20Check[0]['days_remaining'], '10 days left at day 20');
    assertSameValue(false, $day20Check[0]['sla_breached'], 'Not breached at day 20');

    $day32Check = $svc->listDsarRequests('OPEN', new DateTimeImmutable('2026-12-03T08:00:00Z'));
    assertSameValue(-2.0, $day32Check[0]['days_remaining'], '2 days overdue at day 32');
    assertSameValue(true, $day32Check[0]['sla_breached'], 'Flagged SLA breach at day 32');
});

echo "\nAll {$total}/{$total} Strict PHP 8.3 PDPA Ledger & Tamper-Detection tests passed.\n";
