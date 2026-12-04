<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Rules\Secrets;

use Lvmorales1\PrivacyScanner\Enums\FindingType;
use Lvmorales1\PrivacyScanner\Rules\AbstractRule;

final class StripeTestKeyRule extends AbstractRule
{
    public function getName(): string     { return 'Stripe Test Key'; }
    public function getCategory(): string { return 'stripe_test_key'; }
    public function getRiskScore(): int   { return 4; }
    protected function getType(): FindingType { return FindingType::Secret; }

    protected function getPattern(): string
    {
        return '/[sr]k_test_[A-Za-z0-9]{24,}/';
    }
}
