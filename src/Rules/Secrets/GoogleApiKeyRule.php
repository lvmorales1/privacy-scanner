<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Rules\Secrets;

use Lvmorales1\PrivacyScanner\Enums\FindingType;
use Lvmorales1\PrivacyScanner\Rules\AbstractRule;

final class GoogleApiKeyRule extends AbstractRule
{
    public function getName(): string     { return 'Google API Key'; }
    public function getCategory(): string { return 'google_api_key'; }
    public function getRiskScore(): int   { return 6; }
    protected function getType(): FindingType { return FindingType::Secret; }

    protected function getPattern(): string
    {
        return '/AIza[0-9A-Za-z\-_]{35}(?![0-9A-Za-z\-_])/';
    }
}
