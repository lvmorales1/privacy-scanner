<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Rules\PersonalData;

use Lvmorales1\PrivacyScanner\Enums\FindingType;
use Lvmorales1\PrivacyScanner\Rules\AbstractRule;

final class WhatsAppIdRule extends AbstractRule
{
    public function getName(): string     { return 'WhatsApp ID (phone number)'; }
    public function getCategory(): string { return 'whatsapp_id'; }
    public function getRiskScore(): int   { return 4; }
    protected function getType(): FindingType { return FindingType::PersonalData; }

    protected function getPattern(): string
    {
        return '/(?<!\d)\d{10,15}@(?:c\.us|s\.whatsapp\.net)\b/';
    }
}
