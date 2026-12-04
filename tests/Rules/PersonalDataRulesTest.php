<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Tests\Rules;

use Lvmorales1\PrivacyScanner\Rules\PersonalData\BrazilianPhoneRule;
use Lvmorales1\PrivacyScanner\Rules\PersonalData\CnpjRule;
use Lvmorales1\PrivacyScanner\Rules\PersonalData\CpfRule;
use Lvmorales1\PrivacyScanner\Rules\PersonalData\EmailRule;
use PHPUnit\Framework\TestCase;

final class PersonalDataRulesTest extends TestCase
{
    public function test_formatted_cpf_is_detected(): void
    {
        $rule = new CpfRule();
        $finding = $rule->check('cpf: 123.456.789-09', 1, 'users.csv');

        $this->assertNotNull($finding);
        $this->assertSame('cpf', $finding->category);
    }

    public function test_unformatted_cpf_is_not_detected(): void
    {
        // We only match formatted CPFs to avoid false positives on random numbers
        $rule = new CpfRule();
        $finding = $rule->check('12345678909', 1, 'users.csv');

        $this->assertNull($finding);
    }

    public function test_cnpj_is_detected(): void
    {
        $rule = new CnpjRule();
        $finding = $rule->check('cnpj: 11.222.333/0001-81', 1, 'companies.csv');

        $this->assertNotNull($finding);
        $this->assertSame('cnpj', $finding->category);
    }

    public function test_email_is_detected(): void
    {
        $rule = new EmailRule();
        $finding = $rule->check('contact: user@example.com', 1, 'contacts.txt');

        $this->assertNotNull($finding);
        $this->assertSame('email', $finding->category);
    }

    public function test_email_with_subdomain_is_detected(): void
    {
        $rule = new EmailRule();
        $finding = $rule->check('user@mail.company.com.br', 1, 'file.txt');

        $this->assertNotNull($finding);
    }

    public function test_invalid_string_is_not_detected_as_email(): void
    {
        $rule = new EmailRule();
        $finding = $rule->check('this is just text with an @ sign', 1, 'file.txt');

        $this->assertNull($finding);
    }

    public function test_brazilian_phone_with_area_code_is_detected(): void
    {
        $rule = new BrazilianPhoneRule();
        $finding = $rule->check('phone: (11) 99999-8888', 1, 'contacts.txt');

        $this->assertNotNull($finding);
        $this->assertSame('phone_br', $finding->category);
    }

    public function test_brazilian_phone_with_country_code_is_detected(): void
    {
        $rule = new BrazilianPhoneRule();
        $finding = $rule->check('+55 11 98765-4321', 1, 'contacts.txt');

        $this->assertNotNull($finding);
    }

    public function test_short_values_reveal_two_characters_on_each_side(): void
    {
        $rule = new EmailRule();
        $finding = $rule->check('maria@gmail.com', 1, 'contacts.txt');

        $this->assertSame('ma***********om', $finding->masked);
    }

    public function test_brazilian_landline_is_detected(): void
    {
        $this->assertNotNull((new BrazilianPhoneRule())->check("'telefone' => '(51) 3322-1100'", 1, 'seed.php'));
    }

    public function test_timestamps_are_not_phone_numbers(): void
    {
        $rule = new BrazilianPhoneRule();

        $this->assertNull($rule->check('see db/auto 20261103-2312 for the table', 1, 'panel.php'));
        $this->assertNull($rule->check('db/auto/20261117-2100-TFG-veg-cota-param-create.sql', 1, 'panel.php'));
    }

    public function test_number_tables_are_not_phone_numbers(): void
    {
        $rule = new BrazilianPhoneRule();

        $this->assertNull($rule->check("'FontBBox' => '[-693 -347 1512 1242]'", 1, 'font.php'));
        $this->assertNull($rule->check('<fraction> 0031 2044 0034;;;1/4', 1, 'UnicodeData.txt'));
        $this->assertNull($rule->check("'match' => 'E015 0902 0901'", 1, 'volt.php'));
    }

    public function test_invalid_area_code_or_prefix_is_not_a_phone_number(): void
    {
        $rule = new BrazilianPhoneRule();

        $this->assertNull($rule->check('(01) 99999-8888', 1, 'contacts.txt'));
        $this->assertNull($rule->check('11 1234-5678', 1, 'contacts.txt'));
    }
}
