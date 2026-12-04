<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Scanner;

use Lvmorales1\PrivacyScanner\Config\ScanConfig;
use Lvmorales1\PrivacyScanner\Finding;

final class ScanResult
{
    /** @var Finding[] */
    private array $findings = [];

    private int $filesScanned = 0;

    private int $baselined = 0;

    public function addFindings(array $findings): void
    {
        foreach ($findings as $finding) {
            $this->findings[] = $finding;
        }
    }

    public function incrementFilesScanned(): void
    {
        $this->filesScanned++;
    }

    /** @return Finding[] */
    public function getFindings(): array
    {
        return $this->findings;
    }

    public function getFilesScanned(): int
    {
        return $this->filesScanned;
    }

    public function removeBaselined(Baseline $baseline): void
    {
        $count = count($this->findings);
        $this->findings = array_values(array_filter($this->findings, fn(Finding $finding): bool => !$baseline->contains($finding)));
        $this->baselined += $count - count($this->findings);
    }

    public function getBaselinedCount(): int
    {
        return $this->baselined;
    }

    public function isEmpty(): bool
    {
        return empty($this->findings);
    }

    public function hasFailingFindings(ScanConfig $config): bool
    {
        foreach ($this->findings as $finding) {
            if ($config->isFailing($finding)) {
                return true;
            }
        }

        return false;
    }

    /** @return array<string, array{label: string, severity: string, count: int}> */
    public function summarizeByCategory(): array
    {
        $findings = $this->findings;
        usort($findings, static fn(Finding $a, Finding $b): int => $b->riskScore <=> $a->riskScore);

        $summary = [];

        foreach ($findings as $finding) {
            $summary[$finding->category] ??= ['label' => $finding->label, 'severity' => $finding->severity->value, 'count' => 0];
            $summary[$finding->category]['count']++;
        }

        return $summary;
    }

    public function getRiskScore(): int
    {
        if ($this->isEmpty()) {
            return 0;
        }

        $total = array_sum(array_map(fn(Finding $f) => $f->riskScore, $this->findings));

        return min(100, $total);
    }
}
