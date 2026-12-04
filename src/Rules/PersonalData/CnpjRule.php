<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Rules\PersonalData;

use Lvmorales1\PrivacyScanner\Enums\FindingType;
use Lvmorales1\PrivacyScanner\Rules\AbstractRule;

final class CnpjRule extends AbstractRule
{
    private const WEIGHTS = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];

    public function getName(): string     { return 'CNPJ (Brazilian Company ID)'; }
    public function getCategory(): string { return 'cnpj'; }
    public function getRiskScore(): int   { return 5; }
    protected function getType(): FindingType { return FindingType::PersonalData; }

    protected function getPattern(): string
    {
        return '/(?:(?i:cnpj)\w*["\']?\h*(?:=>|:|=|,)\h*["\']?\K\d{14}|(?<![\w.])[0-9A-Z]{2}\.[0-9A-Z]{3}\.[0-9A-Z]{3}\/[0-9A-Z]{4}-\d{2})(?!\d)/';
    }

    protected function isValidMatch(string $value, array $groups): bool
    {
        $chars = preg_replace('/[.\/-]/', '', $value);

        if (preg_match('/^(.)\1{13}$/', $chars)) {
            return false;
        }

        for ($length = 12; $length < 14; $length++) {
            $weights = array_slice(self::WEIGHTS, 13 - $length);
            $sum = 0;
            for ($i = 0; $i < $length; $i++) {
                $sum += (ord($chars[$i]) - 48) * $weights[$i];
            }

            $rest = $sum % 11;
            if ((int) $chars[$length] !== ($rest < 2 ? 0 : 11 - $rest)) {
                return false;
            }
        }

        return true;
    }
}
