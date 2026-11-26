<?php

declare(strict_types=1);

namespace App;

use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use PDO;
use RuntimeException;
use Throwable;

enum ConsentAction: string
{
    case GRANTED = 'GRANTED';
    case WITHDRAWN = 'WITHDRAWN';
}

enum DsarRequestType: string
{
    case ACCESS = 'ACCESS';
    case ERASURE = 'ERASURE';
    case PORTABILITY = 'PORTABILITY';
    case OBJECTION = 'OBJECTION';
}

final class PdpaLedgerService
{
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
    public const STATUTORY_DSAR_SLA_DAYS = 30;

    private PDO $pdo;
    private string $pepperKey;

    public function __construct(string $sqlitePath, string $pepperKey)
    {
        if (strlen(trim($pepperKey)) < 16) {
            throw new InvalidArgumentException(
                'PDPA_PEPPER_KEY must be at least 16 characters to protect subject tokens.'
            );
        }

        $this->pepperKey = $pepperKey;

        if ($sqlitePath !== ':memory:') {
            $dir = dirname($sqlitePath);
            if (!is_dir($dir) && !mkdir($dir, 0750, true) && !is_dir($dir)) {
                throw new RuntimeException("Unable to create database directory: {$dir}");
            }
        }

        $this->pdo = new PDO("sqlite:{$sqlitePath}", null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);

        $this->pdo->exec('PRAGMA journal_mode = WAL;');
        $this->pdo->exec('PRAGMA foreign_keys = ON;');
        $this->pdo->exec('PRAGMA busy_timeout = 5000;');

        $this->initializeSchema();
    }

    public function getPdo(): PDO
    {
        return $this->pdo;
    }

    private function initializeSchema(): void
    {
        $this->pdo->exec(
            <<<'SQL'
            CREATE TABLE IF NOT EXISTS consent_ledger (
                seq INTEGER PRIMARY KEY,
                subject_token TEXT NOT NULL,
                purpose_code TEXT NOT NULL,
                action TEXT NOT NULL CHECK (action IN ('GRANTED', 'WITHDRAWN')),
                policy_version TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL UNIQUE
            );

            CREATE INDEX IF NOT EXISTS idx_consent_subject_purpose
                ON consent_ledger (subject_token, purpose_code, seq DESC);

            CREATE TABLE IF NOT EXISTS dsar_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                subject_token TEXT NOT NULL,
                request_type TEXT NOT NULL CHECK (request_type IN ('ACCESS', 'ERASURE', 'PORTABILITY', 'OBJECTION')),
                status TEXT NOT NULL CHECK (status IN ('OPEN', 'COMPLETED', 'REJECTED')),
                requested_at TEXT NOT NULL,
                sla_due_at TEXT NOT NULL,
                resolved_at TEXT DEFAULT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_dsar_status_due
                ON dsar_requests (status, sla_due_at ASC);
            SQL
        );
    }

    /**
     * Deterministically pseudonymize PII (email, phone, national ID) using HMAC-SHA256.
     */
    public function pseudonymizeSubject(string $rawIdentifier): string
    {
        $normalized = strtolower(trim($rawIdentifier));
        if ($normalized === '') {
            throw new InvalidArgumentException('subject_identifier cannot be empty.');
        }

        return hash_hmac('sha256', $normalized, $this->pepperKey);
    }

    public static function computeEntryHash(
        int $seq,
        string $prevHash,
        string $subjectToken,
        string $purposeCode,
        string $action,
        string $policyVersion,
        string $recordedAt
    ): string {
        $canonical = implode('|', [
            (string) $seq,
            $prevHash,
            $subjectToken,
            $purposeCode,
            $action,
            $policyVersion,
            $recordedAt,
        ]);

        return hash('sha256', $canonical);
    }

    /**
     * Append an immutable consent event inside an atomic SQLite BEGIN IMMEDIATE lock.
     *
     * @return array<string, int|string>
     */
    public function recordConsent(
        string $subjectIdentifier,
        string $purposeCode,
        ConsentAction $action,
        string $policyVersion,
        ?DateTimeImmutable $now = null
    ): array {
        $subjectToken = $this->pseudonymizeSubject($subjectIdentifier);
        $cleanPurpose = strtoupper(trim($purposeCode));
        $cleanVersion = trim($policyVersion);

        if (preg_match('/^[A-Z0-9_]{3,64}$/', $cleanPurpose) !== 1) {
            throw new InvalidArgumentException(
                'purpose_code must be 3-64 uppercase alphanumeric/underscore characters.'
            );
        }

        if (preg_match('/^[A-Za-z0-9._-]{1,32}$/', $cleanVersion) !== 1) {
            throw new InvalidArgumentException(
                'policy_version must be 1-32 valid version characters (e.g. v2.1).'
            );
        }

        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
        $recordedAt = $utcNow->format('Y-m-d\TH:i:s\Z');

        $this->pdo->exec('BEGIN IMMEDIATE TRANSACTION');
        try {
            $tailRow = $this->pdo
                ->query('SELECT seq, entry_hash FROM consent_ledger ORDER BY seq DESC LIMIT 1')
                ->fetch();

            $nextSeq = is_array($tailRow) ? ((int) $tailRow['seq']) + 1 : 1;
            $prevHash = is_array($tailRow) ? (string) $tailRow['entry_hash'] : self::GENESIS_HASH;

            $entryHash = self::computeEntryHash(
                $nextSeq,
                $prevHash,
                $subjectToken,
                $cleanPurpose,
                $action->value,
                $cleanVersion,
                $recordedAt
            );

            $stmt = $this->pdo->prepare(
                <<<'SQL'
                INSERT INTO consent_ledger (
                    seq, subject_token, purpose_code, action, policy_version, recorded_at, prev_hash, entry_hash
                ) VALUES (
                    :seq, :subject_token, :purpose_code, :action, :policy_version, :recorded_at, :prev_hash, :entry_hash
                )
                SQL
            );

            $stmt->execute([
                ':seq' => $nextSeq,
                ':subject_token' => $subjectToken,
                ':purpose_code' => $cleanPurpose,
                ':action' => $action->value,
                ':policy_version' => $cleanVersion,
                ':recorded_at' => $recordedAt,
                ':prev_hash' => $prevHash,
                ':entry_hash' => $entryHash,
            ]);

            $this->pdo->exec('COMMIT');

            return [
                'seq' => $nextSeq,
                'subject_token' => $subjectToken,
                'purpose_code' => $cleanPurpose,
                'action' => $action->value,
                'policy_version' => $cleanVersion,
                'recorded_at' => $recordedAt,
                'prev_hash' => $prevHash,
                'entry_hash' => $entryHash,
            ];
        } catch (Throwable $e) {
            try {
                $this->pdo->exec('ROLLBACK');
            } catch (Throwable) {
            }
            throw $e;
        }
    }

    /**
     * Resolve latest active consent status per purpose for a given data subject.
     *
     * @return array<string, mixed>
     */
    public function getSubjectConsentState(string $subjectIdentifier): array
    {
        $subjectToken = $this->pseudonymizeSubject($subjectIdentifier);

        $stmt = $this->pdo->prepare(
            <<<'SQL'
            SELECT seq, purpose_code, action, policy_version, recorded_at, entry_hash
            FROM consent_ledger
            WHERE subject_token = :token
            ORDER BY seq ASC
            SQL
        );
        $stmt->execute([':token' => $subjectToken]);
        $history = $stmt->fetchAll();

        $currentByPurpose = [];
        foreach ($history as $row) {
            $purpose = (string) $row['purpose_code'];
            $currentByPurpose[$purpose] = [
                'purpose_code' => $purpose,
                'active_consent' => $row['action'] === ConsentAction::GRANTED->value,
                'latest_action' => $row['action'],
                'policy_version' => $row['policy_version'],
                'updated_at' => $row['recorded_at'],
                'ledger_seq' => (int) $row['seq'],
                'entry_hash' => $row['entry_hash'],
            ];
        }

        return [
            'subject_token' => $subjectToken,
            'total_ledger_events' => count($history),
            'purposes' => array_values($currentByPurpose),
        ];
    }

    /**
     * Recompute the entire SHA-256 hash chain from genesis to detect tampering or row deletion.
     *
     * @return array<string, mixed>
     */
    public function verifyLedgerIntegrity(): array
    {
        $rows = $this->pdo
            ->query('SELECT * FROM consent_ledger ORDER BY seq ASC')
            ->fetchAll();

        $expectedSeq = 1;
        $expectedPrevHash = self::GENESIS_HASH;

        foreach ($rows as $index => $row) {
            $seq = (int) $row['seq'];

            if ($seq !== $expectedSeq) {
                return [
                    'valid' => false,
                    'checked_rows' => $index,
                    'compromised_seq' => $expectedSeq,
                    'reason' => "Sequence gap detected: expected seq {$expectedSeq}, found {$seq}.",
                ];
            }

            if ((string) $row['prev_hash'] !== $expectedPrevHash) {
                return [
                    'valid' => false,
                    'checked_rows' => $index,
                    'compromised_seq' => $seq,
                    'reason' => "Broken prev_hash link at seq {$seq}.",
                ];
            }

            $recomputed = self::computeEntryHash(
                $seq,
                (string) $row['prev_hash'],
                (string) $row['subject_token'],
                (string) $row['purpose_code'],
                (string) $row['action'],
                (string) $row['policy_version'],
                (string) $row['recorded_at']
            );

            if (!hash_equals($recomputed, (string) $row['entry_hash'])) {
                return [
                    'valid' => false,
                    'checked_rows' => $index,
                    'compromised_seq' => $seq,
                    'reason' => "SHA-256 payload hash mismatch at seq {$seq} (unauthorized row mutation).",
                ];
            }

            $expectedPrevHash = $recomputed;
            $expectedSeq++;
        }

        return [
            'valid' => true,
            'checked_rows' => count($rows),
            'head_hash' => $expectedPrevHash,
            'compromised_seq' => null,
        ];
    }

    /**
     * Open a Data Subject Access Request (DSAR) with a 30-day statutory SLA under Thailand PDPA.
     *
     * @return array<string, int|string>
     */
    public function createDsarRequest(
        string $subjectIdentifier,
        DsarRequestType $requestType,
        ?DateTimeImmutable $requestedAt = null
    ): array {
        $subjectToken = $this->pseudonymizeSubject($subjectIdentifier);
        $utcRequested = ($requestedAt ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
        $utcDue = $utcRequested->modify(sprintf('+%d days', self::STATUTORY_DSAR_SLA_DAYS));

        $reqIso = $utcRequested->format('Y-m-d\TH:i:s\Z');
        $dueIso = $utcDue->format('Y-m-d\TH:i:s\Z');

        $stmt = $this->pdo->prepare(
            <<<'SQL'
            INSERT INTO dsar_requests (subject_token, request_type, status, requested_at, sla_due_at)
            VALUES (:subject_token, :request_type, 'OPEN', :requested_at, :sla_due_at)
            SQL
        );
        $stmt->execute([
            ':subject_token' => $subjectToken,
            ':request_type' => $requestType->value,
            ':requested_at' => $reqIso,
            ':sla_due_at' => $dueIso,
        ]);

        $ticketId = (int) $this->pdo->lastInsertId();

        return [
            'ticket_id' => $ticketId,
            'subject_token' => $subjectToken,
            'request_type' => $requestType->value,
            'status' => 'OPEN',
            'requested_at' => $reqIso,
            'sla_due_at' => $dueIso,
            'statutory_sla_days' => self::STATUTORY_DSAR_SLA_DAYS,
        ];
    }

    /**
     * List DSAR tickets with remaining SLA days calculation for DPO operations.
     *
     * @return list<array<string, mixed>>
     */
    public function listDsarRequests(?string $status = null, ?DateTimeImmutable $asOf = null): array
    {
        $nowUtc = ($asOf ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));

        if ($status !== null && $status !== '') {
            $stmt = $this->pdo->prepare(
                'SELECT * FROM dsar_requests WHERE status = :status ORDER BY sla_due_at ASC'
            );
            $stmt->execute([':status' => strtoupper(trim($status))]);
            $rows = $stmt->fetchAll();
        } else {
            $rows = $this->pdo
                ->query('SELECT * FROM dsar_requests ORDER BY sla_due_at ASC')
                ->fetchAll();
        }

        $result = [];
        foreach ($rows as $row) {
            $dueDt = new DateTimeImmutable((string) $row['sla_due_at'], new DateTimeZone('UTC'));
            $secondsRemaining = $dueDt->getTimestamp() - $nowUtc->getTimestamp();
            $daysRemaining = round($secondsRemaining / 86400, 2);

            $result[] = [
                'ticket_id' => (int) $row['id'],
                'subject_token' => $row['subject_token'],
                'request_type' => $row['request_type'],
                'status' => $row['status'],
                'requested_at' => $row['requested_at'],
                'sla_due_at' => $row['sla_due_at'],
                'days_remaining' => $daysRemaining,
                'sla_breached' => $row['status'] === 'OPEN' && $secondsRemaining < 0,
            ];
        }

        return $result;
    }
}
