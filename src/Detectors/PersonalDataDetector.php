<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Detectors;

use Lvmorales1\PrivacyScanner\Rules\PersonalData\BrazilianPhoneRule;
use Lvmorales1\PrivacyScanner\Rules\PersonalData\CnpjRule;
use Lvmorales1\PrivacyScanner\Rules\PersonalData\CpfRule;
use Lvmorales1\PrivacyScanner\Rules\PersonalData\EmailRule;
use Lvmorales1\PrivacyScanner\Rules\PersonalData\WhatsAppIdRule;

final class PersonalDataDetector extends RuleDetector
{
    /** @param string[] $ignoredEmailDomains */
    public function __construct(private readonly array $ignoredEmailDomains = []) {}

    protected function getRules(): array
    {
        return [
            new CpfRule(),
            new CnpjRule(),
            new BrazilianPhoneRule(),
            new WhatsAppIdRule(),
            new EmailRule($this->ignoredEmailDomains),
        ];
    }
}
