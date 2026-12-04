<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Rules\PersonalData;

use Lvmorales1\PrivacyScanner\Enums\FindingType;
use Lvmorales1\PrivacyScanner\Rules\AbstractRule;

final class EmailRule extends AbstractRule
{
    private const PLACEHOLDER_DOMAINS = [
        'example.com', 'example.org', 'example.net', 'example', 'test', 'invalid', 'localhost', 'local',
        'exemplo.com', 'exemplo.com.br', 'dominio.com', 'dominio.com.br', 'seudominio.com.br',
        'domain.com', 'yourdomain.com', 'company.com', 'empresa.com.br', 'email.com',
        'test.com', 'teste.com', 'teste.com.br', 'noreply.github.com',
    ];

    private const FILE_EXTENSIONS = ['png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'ico', 'css', 'js', 'ts', 'vue', 'php', 'html', 'json'];

    private const WHATSAPP_DOMAINS = ['c.us', 'g.us', 's.whatsapp.net'];

    /** @param string[] $ignoredDomains */
    public function __construct(private readonly array $ignoredDomains = []) {}

    public function getName(): string     { return 'Email Address'; }
    public function getCategory(): string { return 'email'; }
    public function getRiskScore(): int   { return 3; }
    protected function getType(): FindingType { return FindingType::PersonalData; }

    protected function getPattern(): string
    {
        return '/\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b/';
    }

    protected function isValidMatch(string $value, array $groups): bool
    {
        [$local, $domain] = explode('@', strtolower($value), 2);

        if ($local === 'git'
            || in_array($domain, self::WHATSAPP_DOMAINS, true)
            || in_array(substr(strrchr($domain, '.'), 1), self::FILE_EXTENSIONS, true)
        ) {
            return false;
        }

        foreach ([...self::PLACEHOLDER_DOMAINS, ...array_map('strtolower', $this->ignoredDomains)] as $ignored) {
            if ($domain === $ignored || str_ends_with($domain, '.' . $ignored)) {
                return false;
            }
        }

        return true;
    }
}
