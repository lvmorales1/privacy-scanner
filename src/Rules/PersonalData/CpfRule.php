<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Rules\PersonalData;

use Lvmorales1\PrivacyScanner\Enums\FindingType;
use Lvmorales1\PrivacyScanner\Rules\AbstractRule;

final class CpfRule extends AbstractRule
{
    public function getName(): string     { return 'CPF (Brazilian Tax ID)'; }
    public function getCategory(): string { return 'cpf'; }
    public function getRiskScore(): int   { return 6; }
    protected function getType(): FindingType { return FindingType::PersonalData; }

    protected function getPattern(): string
    {
        return '/(?:(?i:cpf)\w*["\']?\h*(?:=>|:|=|,)\h*["\']?\K\d{11}|(?<![\d.])\d{3}\.\d{3}\.\d{3}-\d{2})(?!\d)/';
    }

    protected function isValidMatch(string $value, array $groups): bool
    {
        $digits = preg_replace('/\D/', '', $value);

        if (preg_match('/^(\d)\1{10}$/', $digits)) {
            return false;
        }

        for ($length = 9; $length < 11; $length++) {
            $sum = 0;
            for ($i = 0; $i < $length; $i++) {
                $sum += (int) $digits[$i] * ($length + 1 - $i);
            }

            if ((int) $digits[$length] !== $sum * 10 % 11 % 10) {
                return false;
            }
        }

        return true;
    }
}
