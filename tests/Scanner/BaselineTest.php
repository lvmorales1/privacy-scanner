<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Tests\Scanner;

use InvalidArgumentException;
use Lvmorales1\PrivacyScanner\Enums\FindingType;
use Lvmorales1\PrivacyScanner\Enums\Severity;
use Lvmorales1\PrivacyScanner\Finding;
use Lvmorales1\PrivacyScanner\Scanner\Baseline;
use Lvmorales1\PrivacyScanner\Scanner\ScanResult;
use PHPUnit\Framework\TestCase;

final class BaselineTest extends TestCase
{
    private string $path;

    protected function setUp(): void
    {
        $this->path = tempnam(sys_get_temp_dir(), 'privacy-scan-baseline-');
    }

    protected function tearDown(): void
    {
        @unlink($this->path);
    }

    public function test_removes_baselined_findings_and_counts_them(): void
    {
        $old = new ScanResult();
        $old->addFindings([$this->finding('config.php', 10, 'AKIA************MPLE')]);
        Baseline::write($old, $this->path);

        $result = new ScanResult();
        $result->addFindings([
            $this->finding('config.php', 42, 'AKIA************MPLE'),
            $this->finding('config.php', 43, 'AKIA************OTHR'),
        ]);
        $result->removeBaselined(Baseline::fromFile($this->path));

        $this->assertSame([43], array_map(fn($f) => $f->line, $result->getFindings()));
        $this->assertSame(1, $result->getBaselinedCount());
    }

    public function test_baseline_file_does_not_contain_values(): void
    {
        $result = new ScanResult();
        $result->addFindings([$this->finding('config.php', 1, 'AKIA************MPLE')]);
        Baseline::write($result, $this->path);

        $this->assertStringNotContainsString('AKIA', file_get_contents($this->path));
    }

    public function test_missing_baseline_file_is_an_error(): void
    {
        $this->expectException(InvalidArgumentException::class);

        Baseline::fromFile('/nonexistent/baseline.json');
    }

    private function finding(string $file, int $line, string $masked): Finding
    {
        return new Finding(
            file: $file,
            line: $line,
            type: FindingType::Secret,
            category: 'aws_key',
            label: 'AWS Access Key',
            masked: $masked,
            riskScore: 9,
            severity: Severity::Critical,
        );
    }
}
