<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Scanner;

use InvalidArgumentException;
use Lvmorales1\PrivacyScanner\Finding;

final class Baseline
{
    /** @param array<string, true> $fingerprints */
    private function __construct(private readonly array $fingerprints) {}

    public static function fromFile(string $path): self
    {
        $data = is_file($path) ? json_decode(file_get_contents($path), true) : null;

        if (!is_array($data['findings'] ?? null)) {
            throw new InvalidArgumentException(sprintf('Invalid or missing baseline file: %s', $path));
        }

        return new self(array_fill_keys(array_column($data['findings'], 'fingerprint'), true));
    }

    public static function write(ScanResult $result, string $path): void
    {
        $findings = array_map(static fn(Finding $finding): array => [
            'fingerprint' => self::fingerprint($finding),
            'category'    => $finding->category,
            'file'        => $finding->file,
        ], $result->getFindings());

        file_put_contents($path, json_encode(['findings' => $findings], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n");
    }

    public function contains(Finding $finding): bool
    {
        return isset($this->fingerprints[self::fingerprint($finding)]);
    }

    private static function fingerprint(Finding $finding): string
    {
        return hash('sha256', implode("\0", [$finding->category, $finding->file, $finding->masked]));
    }
}
