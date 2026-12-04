<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Detectors;

use Lvmorales1\PrivacyScanner\Rules\Secrets\AwsKeyRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\DatabaseUrlRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\GithubTokenRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\JwtRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\OpenAiKeyRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\SshPrivateKeyRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\StripeKeyRule;

final class SecretDetector extends RuleDetector
{
    protected function getRules(): array
    {
        return [
            new SshPrivateKeyRule(),
            new AwsKeyRule(),
            new StripeKeyRule(),
            new GithubTokenRule(),
            new OpenAiKeyRule(),
            new DatabaseUrlRule(),
            new JwtRule(),
        ];
    }
}
