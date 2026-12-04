<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Tests\Detectors;

use Lvmorales1\PrivacyScanner\Detectors\PersonalDataDetector;
use Lvmorales1\PrivacyScanner\Detectors\SecretDetector;
use PHPUnit\Framework\TestCase;

final class RuleDetectorTest extends TestCase
{
    public function test_reports_correct_line_numbers_for_whole_file(): void
    {
        $content = "<?php\n\n\$aws = 'AKIAIOSFODNN7EXAMPLE';\n// nothing here\n\$gh = 'ghp_16C7e42F292c6912E7710c838347Ae178B4a';\n";

        $findings = (new SecretDetector())->detect('config.php', $content);

        $this->assertCount(2, $findings);
        $this->assertSame([3, 5], array_map(fn($f) => $f->line, $findings));
        $this->assertSame(['aws_key', 'github_token'], array_map(fn($f) => $f->category, $findings));
    }

    public function test_findings_are_sorted_by_line(): void
    {
        $content = "maria@gmail.com\ncpf: 123.456.789-09\n";

        $findings = (new PersonalDataDetector())->detect('users.txt', $content);

        $this->assertSame([1, 2], array_map(fn($f) => $f->line, $findings));
    }

    public function test_phone_number_does_not_span_line_breaks(): void
    {
        $findings = (new PersonalDataDetector())->detect('data.txt', "id 11\n98765-4321\n");

        $this->assertSame([], $findings);
    }

    public function test_reports_every_distinct_match_on_a_line(): void
    {
        $content = "to: maria@gmail.com, joao@gmail.com, maria@gmail.com\n";

        $findings = (new PersonalDataDetector())->detect('mail.php', $content);

        $this->assertCount(2, $findings);
        $this->assertSame([1, 1], array_map(fn($f) => $f->line, $findings));
    }

    public function test_ignore_comment_skips_its_own_line(): void
    {
        $content = "\$a = 'AKIAIOSFODNN7EXAMPLE'; // privacy-scan:ignore\n\$b = 'AKIAIOSFODNN7EXAMPLF';\n";

        $findings = (new SecretDetector())->detect('config.php', $content);

        $this->assertSame([2], array_map(fn($f) => $f->line, $findings));
    }

    public function test_ignore_next_line_comment_skips_only_the_next_line(): void
    {
        $content = "// privacy-scan:ignore-next-line\n\$a = 'AKIAIOSFODNN7EXAMPLE';\n\$b = 'AKIAIOSFODNN7EXAMPLF';\n";

        $findings = (new SecretDetector())->detect('config.php', $content);

        $this->assertSame([3], array_map(fn($f) => $f->line, $findings));
    }

    public function test_empty_content_has_no_findings(): void
    {
        $this->assertSame([], (new SecretDetector())->detect('empty.txt', ''));
    }
}
