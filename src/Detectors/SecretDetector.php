<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Detectors;

use Lvmorales1\PrivacyScanner\Rules\Secrets\AnthropicKeyRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\AwsKeyRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\DatabaseUrlRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\GithubTokenRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\GoogleApiKeyRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\HardcodedCredentialRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\JwtRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\OpenAiKeyRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\PrivateKeyRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\StripeKeyRule;
use Lvmorales1\PrivacyScanner\Rules\Secrets\StripeTestKeyRule;

final class SecretDetector extends RuleDetector
{
    protected function getRules(): array
    {
        return [
            new PrivateKeyRule(),
            new AwsKeyRule(),
            new StripeKeyRule(),
            new StripeTestKeyRule(),
            new GithubTokenRule(),
            new OpenAiKeyRule(),
            new AnthropicKeyRule(),
            new GoogleApiKeyRule(),
            new DatabaseUrlRule(),
            new JwtRule(),
            new HardcodedCredentialRule(),
        ];
    }
}
