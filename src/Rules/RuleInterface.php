<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Rules;

use Lvmorales1\PrivacyScanner\Finding;

interface RuleInterface
{
    public function getName(): string;

    public function getCategory(): string;

    public function getRiskScore(): int;

    /** @return list<array{value: string, offset: int}> */
    public function match(string $content): array;

    public function createFinding(string $filePath, int $lineNumber, string $value): Finding;

    public function check(string $line, int $lineNumber, string $filePath): ?Finding;
}
