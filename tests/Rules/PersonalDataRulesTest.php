<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Tests\Rules;

use Lvmorales1\PrivacyScanner\Rules\PersonalData\BrazilianPhoneRule;
use Lvmorales1\PrivacyScanner\Rules\PersonalData\CnpjRule;
use Lvmorales1\PrivacyScanner\Rules\PersonalData\CpfRule;
use Lvmorales1\PrivacyScanner\Rules\PersonalData\EmailRule;
use Lvmorales1\PrivacyScanner\Rules\PersonalData\WhatsAppIdRule;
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
        $finding = $rule->check('contact: maria.silva@gmail.com', 1, 'contacts.txt');

        $this->assertNotNull($finding);
        $this->assertSame('email', $finding->category);
    }

    public function test_email_with_subdomain_is_detected(): void
    {
        $rule = new EmailRule();
        $finding = $rule->check('user@mail.company.com.br', 1, 'file.txt');

        $this->assertNotNull($finding);
    }

    public function test_placeholder_domains_are_not_detected_as_email(): void
    {
        $rule = new EmailRule();

        $this->assertNull($rule->check('contact: user@example.com', 1, 'README.md'));
        $this->assertNull($rule->check('admin@demo.local', 1, '.env.example'));
        $this->assertNull($rule->check('fulano@exemplo.com.br', 1, 'form.vue'));
    }

    public function test_image_names_are_not_detected_as_email(): void
    {
        $this->assertNull((new EmailRule())->check('<img src="logo@2x.png">', 1, 'index.html'));
    }

    public function test_whatsapp_ids_are_not_detected_as_email(): void
    {
        $rule = new EmailRule();

        $this->assertNull($rule->check("to: '5511987654321@c.us'", 1, 'bot.js'));
        $this->assertNull($rule->check("jid: '5511987654321@s.whatsapp.net'", 1, 'bot.js'));
    }

    public function test_git_ssh_urls_are_not_detected_as_email(): void
    {
        $this->assertNull((new EmailRule())->check('git clone git@github.com:org/repo.git', 1, 'README.md'));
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

    public function test_cpf_with_invalid_check_digits_is_not_detected(): void
    {
        $rule = new CpfRule();

        $this->assertNull($rule->check('cpf: 123.456.789-00', 1, 'users.csv'));
        $this->assertNull($rule->check('cpf: 111.111.111-11', 1, 'users.csv'));
    }

    public function test_labelled_unformatted_cpf_is_detected(): void
    {
        $rule = new CpfRule();

        $this->assertNotNull($rule->check("'cpf' => '12345678909'", 1, 'seed.php'));
        $this->assertNotNull($rule->check('"cpf_aluno": "12345678909"', 1, 'seed.json'));
        $this->assertNotNull($rule->check('$cpf = "12345678909";', 1, 'seed.php'));
    }

    public function test_cnpj_with_invalid_check_digits_is_not_detected(): void
    {
        $this->assertNull((new CnpjRule())->check('cnpj: 11.222.333/0001-80', 1, 'companies.csv'));
    }

    public function test_labelled_unformatted_cnpj_is_detected(): void
    {
        $this->assertNotNull((new CnpjRule())->check("'cnpj' => '11222333000181'", 1, 'seed.php'));
    }

    public function test_alphanumeric_cnpj_is_detected(): void
    {
        $rule = new CnpjRule();

        $this->assertNotNull($rule->check('cnpj: 12.ABC.345/01DE-35', 1, 'companies.csv'));
        $this->assertNull($rule->check('cnpj: 12.ABC.345/01DE-36', 1, 'companies.csv'));
    }

    public function test_whatsapp_id_is_detected(): void
    {
        $rule = new WhatsAppIdRule();

        $finding = $rule->check("to: '5511987654321@c.us'", 1, 'bot.js');
        $this->assertNotNull($finding);
        $this->assertSame('whatsapp_id', $finding->category);
        $this->assertNotNull($rule->check('5511987654321@s.whatsapp.net', 1, 'bot.js'));
    }

    public function test_whatsapp_group_and_short_ids_are_not_detected(): void
    {
        $rule = new WhatsAppIdRule();

        $this->assertNull($rule->check('120363041234567890@g.us', 1, 'bot.js'));
        $this->assertNull($rule->check('status@broadcast', 1, 'bot.js'));
        $this->assertNull($rule->check('123@c.us', 1, 'bot.js'));
    }

    public function test_ignored_email_domains_include_subdomains(): void
    {
        $rule = new EmailRule(['hubsys.io']);

        $this->assertNull($rule->check('dev@hubsys.io', 1, 'config.php'));
        $this->assertNull($rule->check('dev@mail.hubsys.io', 1, 'config.php'));
        $this->assertNotNull($rule->check('maria@gmail.com', 1, 'config.php'));
    }
}
