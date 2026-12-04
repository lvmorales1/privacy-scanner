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
        return '/(?<![\w+\/.\-])(?<value>(?:\+55\h?)?(?:\(\h?[1-9][1-9]\h?\)|[1-9][1-9])[\h.\-]?(?:9\h?\d{4}|[2-5]\d{3})[\h.\-]\d{4})(?![\w\/\-])/';
    }
}
