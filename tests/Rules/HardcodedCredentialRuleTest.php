<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Tests\Rules;

use Lvmorales1\PrivacyScanner\Enums\Severity;
use Lvmorales1\PrivacyScanner\Rules\Secrets\HardcodedCredentialRule;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class HardcodedCredentialRuleTest extends TestCase
{
    public static function credentials(): array
    {
        return [
            'php define'          => ["define('PASS_DB', 'Egali@2020');", 'Egali@2020'],
            'php variable'        => ['$sPassDb = "s3cr3tPass";', 's3cr3tPass'],
            'php property'        => ['$mail->Password = "d31m10x";', 'd31m10x'],
            'php array'           => ["'client_secret' => 'a1b2c3d4e5f6',", 'a1b2c3d4e5f6'],
            'json'                => ['"api_key": "k_9f8e7d6c5b4a"', 'k_9f8e7d6c5b4a'],
            'js object'           => ["webhookSecret: 'segredo-123',", 'segredo-123'],
            'portuguese'          => ['$senha = "minhaSenha99";', 'minhaSenha99'],
            'env file'            => ['PUSHER_APP_SECRET=a33e1f9c0d', 'a33e1f9c0d'],
            'env file quoted'     => ['AWS_SECRET_ACCESS_KEY="Lxha8273hdkKs"', 'Lxha8273hdkKs'],
            'commented out'       => ['//$password = "Inov2019!";', 'Inov2019!'],
            'api key name'        => ["const API_KEY = 'f00dbabe1234';", 'f00dbabe1234'],
        ];
    }

    public static function nonCredentials(): array
    {
        return [
            'sql in variable'        => ['$sSqlPass = "SELECT * FROM cotacao_passageiro WHERE id = 1";'],
            'laravel cast'           => ["'password' => 'hashed',"],
            'validation rules'       => ["'password' => 'required|string|min:8',"],
            'env reference'          => ["'secret' => env('APP_SECRET'),"],
            'env interpolation'      => ['DB_PASSWORD=${DB_PASS}'],
            'translation key'        => ["'password' => 'auth.password',"],
            'ui label'               => ['password: "Contraseña",'],
            'fetch option'           => ["credentials: 'include',"],
            'plural counter'         => ['colTokens: "Tokens",'],
            'storage key'            => ['const TOKEN_STORAGE_KEY = "hub-admin-token";'],
            'token key name'         => ['const LEGACY_TOKEN_KEY = "@Student:token";'],
            'error code'             => ['INVALID_CREDENTIALS: "AUTH_INVALID_CREDENTIALS",'],
            'placeholder'            => ['ANTHROPIC_API_KEY=sk-ant-xxxxxx'],
            'masked'                 => ["'password' => '********',"],
            'your placeholder'       => ["'api_key' => 'your_api_key_here',"],
            'url field'              => ["'token_url' => 'https://oauth2.example.com/token',"],
            'key file path'          => ["'private_key' => 'storage/keys/private.pem',"],
            'comparison'             => ['if ($password == "abcdef123") {'],
            'secretaria'             => ["'secretaria_email' => 'secretaria.escola',"],
            'not a secret key'       => ["'username' => 'jondoe123',"],
            'short value'            => ['$pwd = "abc";'],
            'php concatenation'      => ["$secret = 'whsec_'.Str::random(40);"],
            'php spaced concatenation' => ["$token = 'prefix_' . bin2hex(random_bytes(16));"],
            'js concatenation'       => ["const apiKey = 'key_abc' + suffix;"],
            'string concatenation'   => ["fetch(API_URL+'?token='+encodeURIComponent(t)+'&x=1')"],
        ];
    }

    #[DataProvider('credentials')]
    public function test_detects_hardcoded_credentials(string $line, string $value): void
    {
        $matches = (new HardcodedCredentialRule())->match($line);

        $this->assertCount(1, $matches, $line);
        $this->assertSame($value, $matches[0]['value']);
    }

    #[DataProvider('nonCredentials')]
    public function test_ignores_non_credentials(string $line): void
    {
        $this->assertSame([], (new HardcodedCredentialRule())->match($line), $line);
    }

    public function test_finding_is_high_severity_secret(): void
    {
        $finding = (new HardcodedCredentialRule())->check('$password = "Inov2019!";', 3, 'mail.php');

        $this->assertSame('hardcoded_credential', $finding->category);
        $this->assertSame(Severity::High, $finding->severity);
        $this->assertSame(3, $finding->line);
    }
}
