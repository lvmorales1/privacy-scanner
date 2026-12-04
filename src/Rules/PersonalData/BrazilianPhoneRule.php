<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Rules\PersonalData;

use Lvmorales1\PrivacyScanner\Enums\FindingType;
use Lvmorales1\PrivacyScanner\Rules\AbstractRule;

final class BrazilianPhoneRule extends AbstractRule
{
    public function getName(): string     { return 'Brazilian Phone Number'; }
    public function getCategory(): string { return 'phone_br'; }
    public function getRiskScore(): int   { return 4; }
    protected function getType(): FindingType { return FindingType::PersonalData; }

    protected function getPattern(): string
    {
        return '/(?:\+55\h?)?(?:\(\d{2}\)|\d{2})\h?\d{4,5}[-\h]\d{4}/';
    }
}
