<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Rules;

use Lvmorales1\PrivacyScanner\Enums\FindingType;
use Lvmorales1\PrivacyScanner\Enums\Severity;
use Lvmorales1\PrivacyScanner\Finding;

abstract class AbstractRule implements RuleInterface
{
    abstract protected function getPattern(): string;

    abstract protected function getType(): FindingType;

    /** @param array<string, string> $groups */
    protected function isValidMatch(string $value, array $groups): bool
    {
        return true;
    }

    public function match(string $content): array
    {
        if (!preg_match_all($this->getPattern(), $content, $sets, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return [];
        }

        $matches = [];

        foreach ($sets as $set) {
            [$value, $offset] = isset($set['value']) && $set['value'][1] >= 0 ? $set['value'] : $set[0];
            $groups = array_map(static fn(array $group): string => $group[0], array_filter($set, 'is_string', ARRAY_FILTER_USE_KEY));

            if ($this->isValidMatch($value, $groups)) {
                $matches[] = ['value' => $value, 'offset' => $offset];
            }
        }

        return $matches;
    }

    public function createFinding(string $filePath, int $lineNumber, string $value): Finding
    {
        return new Finding(
            file: $filePath,
            line: $lineNumber,
            type: $this->getType(),
            category: $this->getCategory(),
            label: $this->getName(),
            masked: $this->mask($value),
            riskScore: $this->getRiskScore(),
            severity: Severity::fromScore($this->getRiskScore()),
        );
    }

    public function check(string $line, int $lineNumber, string $filePath): ?Finding
    {
        $first = $this->match($line)[0] ?? null;

        return $first === null ? null : $this->createFinding($filePath, $lineNumber, $first['value']);
    }

    private function mask(string $value): string
    {
        $len = mb_strlen($value);

        if ($len <= 8) {
            return str_repeat('*', $len);
        }

        $keep = $len <= 16 ? 2 : 4;

        return mb_substr($value, 0, $keep) . str_repeat('*', $len - 2 * $keep) . mb_substr($value, -$keep);
    }
}
