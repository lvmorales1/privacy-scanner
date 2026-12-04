<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Tests\Detectors;

use Lvmorales1\PrivacyScanner\Detectors\SensitiveFileDetector;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SensitiveFileDetectorTest extends TestCase
{
    public static function sensitiveFiles(): array
    {
        return [
            ['.env', 'env_file'],
            ['Stripe/.env', 'env_file'],
            ['.env.production', 'env_file'],
            ['certs/client.p12', 'keystore_file'],
            ['android/app/release.keystore', 'keystore_file'],
            ['.ssh/id_rsa', 'private_key_file'],
            ['public/.htpasswd', 'credentials_file'],
        ];
    }

    public static function safeFiles(): array
    {
        return [['.env.example'], ['.env.sample'], ['.env.dist'], ['environment.ts'], ['id_rsa.pub'], ['certs/cert.pem']];
    }

    #[DataProvider('sensitiveFiles')]
    public function test_flags_sensitive_files(string $path, string $category): void
    {
        $findings = (new SensitiveFileDetector())->detect($path, '');

        $this->assertCount(1, $findings);
        $this->assertSame($category, $findings[0]->category);
        $this->assertSame(0, $findings[0]->line);
    }

    #[DataProvider('safeFiles')]
    public function test_ignores_safe_files(string $path): void
    {
        $this->assertSame([], (new SensitiveFileDetector())->detect($path, ''));
    }
}
