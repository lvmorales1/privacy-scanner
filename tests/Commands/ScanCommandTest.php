<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Tests\Commands;

use Lvmorales1\PrivacyScanner\Commands\ScanCommand;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Tester\CommandTester;

final class ScanCommandTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/privacy-scan-' . bin2hex(random_bytes(6));
        mkdir("{$this->dir}/repo/.git", 0777, true);
        mkdir("{$this->dir}/repo/api/tests", 0777, true);
        file_put_contents("{$this->dir}/repo/api/tests/FooTest.php", "\$key = 'AKIAIOSFODNN7EXAMPLE';\n");
    }

    protected function tearDown(): void
    {
        exec('rm -rf ' . escapeshellarg($this->dir));
    }

    public function test_uses_config_from_a_parent_directory_inside_the_repository(): void
    {
        file_put_contents("{$this->dir}/repo/privacy-scan.json", '{"exclude_paths": ["tests"]}');

        $this->assertSame(0, $this->scan("{$this->dir}/repo/api"));
    }

    public function test_ignores_config_above_the_repository_root(): void
    {
        file_put_contents("{$this->dir}/privacy-scan.json", '{"exclude_paths": ["tests"]}');

        $this->assertSame(1, $this->scan("{$this->dir}/repo/api"));
    }

    public function test_anchored_exclude_paths_are_relative_to_the_config_file(): void
    {
        file_put_contents("{$this->dir}/repo/privacy-scan.json", '{"exclude_paths": ["api/tests"]}');

        $this->assertSame(0, $this->scan("{$this->dir}/repo/api"));
        $this->assertSame(0, $this->scan("{$this->dir}/repo"));
    }

    private function scan(string $path): int
    {
        return (new CommandTester(new ScanCommand()))->execute(['path' => $path]);
    }
}
