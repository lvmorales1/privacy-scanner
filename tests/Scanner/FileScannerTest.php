<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Tests\Scanner;

use Lvmorales1\PrivacyScanner\Config\ScanConfig;
use Lvmorales1\PrivacyScanner\Detectors\PersonalDataDetector;
use Lvmorales1\PrivacyScanner\Detectors\SecretDetector;
use Lvmorales1\PrivacyScanner\Detectors\SensitiveFileDetector;
use Lvmorales1\PrivacyScanner\Scanner\FileScanner;
use Lvmorales1\PrivacyScanner\Scanner\ScanResult;
use PHPUnit\Framework\TestCase;

final class FileScannerTest extends TestCase
{
    private const AWS_KEY = "\$key = 'AKIAIOSFODNN7EXAMPLE';\n";

    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/privacy-scan-' . bin2hex(random_bytes(6));
        mkdir($this->dir);
    }

    protected function tearDown(): void
    {
        exec('rm -rf ' . escapeshellarg($this->dir));
    }

    public function test_scans_tracked_files_even_when_gitignored(): void
    {
        $this->write('.gitignore', ".env\n");
        $this->write('.env', 'AWS_KEY=AKIAIOSFODNN7EXAMPLE');
        $this->git('init -q');
        $this->git('add -f .env .gitignore');

        $categories = $this->categories($this->scan());

        $this->assertContains('env_file', $categories);
        $this->assertContains('aws_key', $categories);
    }

    public function test_skips_untracked_ignored_files_in_git_repositories(): void
    {
        $this->write('.gitignore', "secret.php\n");
        $this->write('secret.php', self::AWS_KEY);
        $this->write('app.php', self::AWS_KEY);
        $this->git('init -q');

        $result = $this->scan();

        $this->assertSame(['app.php'], array_map(fn($f) => $f->file, $result->getFindings()));
    }

    public function test_walks_the_filesystem_outside_git(): void
    {
        $this->write('app.php', self::AWS_KEY);
        $this->write('node_modules/lib/index.js', self::AWS_KEY);

        $result = $this->scan();

        $this->assertSame(['app.php'], array_map(fn($f) => $f->file, $result->getFindings()));
    }

    public function test_lock_files_are_skipped(): void
    {
        $this->write('package-lock.json', self::AWS_KEY);
        $this->write('web/pnpm-lock.yaml', self::AWS_KEY);
        $this->write('composer.lock', self::AWS_KEY);
        $this->write('app.php', self::AWS_KEY);

        $result = $this->scan();

        $this->assertSame(['app.php'], array_map(fn($f) => $f->file, $result->getFindings()));
    }

    public function test_binary_files_are_only_checked_by_name(): void
    {
        $this->write('data.bin.dat', "\0\0" . self::AWS_KEY);
        $this->write('cert.p12', "\0\0binary");

        $result = $this->scan();

        $this->assertSame(['keystore_file'], $this->categories($result));
        $this->assertSame(2, $result->getFilesScanned());
    }

    public function test_config_excludes_paths_and_ignores_rules(): void
    {
        $this->write('tests/FooTest.php', self::AWS_KEY);
        $this->write('app.php', self::AWS_KEY . "\$jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123';\n");

        $result = $this->scan(new ScanConfig(excludePaths: ['tests'], ignoreRules: ['jwt']));

        $this->assertSame(['aws_key'], $this->categories($result));
        $this->assertSame(1, $result->getFilesScanned());
    }

    public function test_many_personal_data_matches_in_one_file_become_one_bulk_finding(): void
    {
        $emails = implode(',', array_map(fn($i) => "aluno{$i}@gmail.com", range(1, 21)));
        $this->write('seed.json', "[{$emails}]\n" . self::AWS_KEY);
        $this->write('contacts.php', implode("\n", array_map(fn($i) => "aluno{$i}@gmail.com", range(1, 20))));

        $findings = (new FileScanner([new SecretDetector(), new PersonalDataDetector()]))->scan($this->dir)->getFindings();
        $seed = array_values(array_filter($findings, fn($f) => $f->file === 'seed.json'));

        $this->assertSame(['aws_key', 'bulk_personal_data'], array_map(fn($f) => $f->category, $seed));
        $this->assertSame('21 × Email Address, e.g. al************om', $seed[1]->masked);
        $this->assertSame(8, $seed[1]->riskScore);
        $this->assertCount(20, array_filter($findings, fn($f) => $f->file === 'contacts.php'));
    }

    public function test_staged_scan_reads_the_index_not_the_working_tree(): void
    {
        $this->git('init -q');
        $this->write('staged.php', self::AWS_KEY);
        $this->write('unstaged.php', self::AWS_KEY);
        $this->git('add staged.php');
        $this->write('staged.php', "<?php\n");

        $result = (new FileScanner([new SecretDetector()]))->scanStaged($this->dir);

        $this->assertSame(['staged.php'], array_map(fn($f) => $f->file, $result->getFindings()));
        $this->assertSame(1, $result->getFilesScanned());
    }

    public function test_staged_scan_outside_git_is_an_error(): void
    {
        $this->expectException(\RuntimeException::class);

        (new FileScanner([new SecretDetector()]))->scanStaged($this->dir);
    }

    private function scan(ScanConfig $config = new ScanConfig()): ScanResult
    {
        return (new FileScanner([new SecretDetector(), new SensitiveFileDetector()], $config))->scan($this->dir);
    }

    private function categories(ScanResult $result): array
    {
        return array_map(fn($f) => $f->category, $result->getFindings());
    }

    private function write(string $path, string $content): void
    {
        @mkdir(dirname("{$this->dir}/{$path}"), 0777, true);
        file_put_contents("{$this->dir}/{$path}", $content);
    }

    private function git(string $args): void
    {
        exec('git -C ' . escapeshellarg($this->dir) . ' ' . $args);
    }
}
