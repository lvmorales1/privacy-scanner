<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Rules\Secrets;

use Lvmorales1\PrivacyScanner\Enums\FindingType;
use Lvmorales1\PrivacyScanner\Rules\AbstractRule;

final class HardcodedCredentialRule extends AbstractRule
{
    private const KEY_WORDS = [
        'password', 'passwd', 'senha', 'secret', 'token', 'apikey', 'accesskey', 'privatekey', 'credential',
    ];

    private const KEY_SEGMENTS = ['pass', 'pwd', 'pw'];

    private const SECRET_KEY_NAMES = '/(?:api|secret|private|access|auth|signing|encryption|master|app|client)key$/';

    private const NON_SECRET_SUFFIXES = [
        'url', 'uri', 'endpoint', 'path', 'file', 'field', 'label', 'placeholder', 'name', 'type', 'length',
        'expires', 'expiration', 'header', 'policy', 'rule', 'rules', 'hint', 'reset', 'confirmation', 'confirm',
        'input', 'column', 'regex', 'prefix', 'route', 'id', 'table', 'min', 'max', 'ttl', 'lifetime', 'enabled',
        'required', 'driver', 'mode', 'format', 'method', 'error', 'message', 'title', 'text',
        'tokens', 'credentials', 'passwords', 'secrets', 'senhas',
    ];

    private const PLACEHOLDER_VALUES = [
        'hashed', 'encrypted', 'string', 'boolean', 'integer', 'required', 'nullable', 'null', 'true', 'false',
        'none', 'undefined', 'password', 'senha', 'secret', 'token', 'changeme', 'example', 'redacted', 'hidden',
        'include', 'omit', 'same-origin', 'confirmed', 'current_password',
    ];

    public function getName(): string     { return 'Hardcoded Credential'; }
    public function getCategory(): string { return 'hardcoded_credential'; }
    public function getRiskScore(): int   { return 7; }
    protected function getType(): FindingType { return FindingType::Secret; }

    protected function getPattern(): string
    {
        $value = '(?<q>["\'])(?<value>[^"\'\r\n]{6,200})\k<q>(?!\h*[.+])';

        return '/(?|'
            . 'define\(\h*["\'](?<key>\w+)["\']\h*,\h*' . $value
            . '|["\'](?<key>[\w.\-]+)["\']\h*(?:=>|:|=(?!=))\h*' . $value
            . '|(?<![\w"\'])\$?(?<key>[A-Za-z_][\w.\-]*)\h*(?:=(?![=>])|:(?!:))\h*' . $value
            . '|(?m:^)\h*(?:export\h+)?(?<key>[A-Za-z_][\w.]*)\h*=\h*(?<q>)(?<value>[^\s"\'#$`;]{6,200})\h*(?m:$)'
            . ')/';
    }

    protected function isValidMatch(string $value, array $groups): bool
    {
        return $this->isSecretKey($groups['key']) && $this->looksLikeSecret($value, $groups['key']);
    }

    private function isSecretKey(string $key): bool
    {
        $segments = preg_split('/[_.\-]+/', strtolower(preg_replace('/(?<=[a-z0-9])(?=[A-Z])/', '_', $key)), -1, PREG_SPLIT_NO_EMPTY);
        $last = end($segments);
        $joined = implode('', $segments);

        if (in_array($last, self::NON_SECRET_SUFFIXES, true)
            || in_array('storage', $segments, true)
            || str_contains($joined, 'secretar')
            || ($last === 'key' && !preg_match(self::SECRET_KEY_NAMES, $joined))
        ) {
            return false;
        }

        foreach (self::KEY_WORDS as $word) {
            if (str_contains($joined, $word)) {
                return true;
            }
        }

        return array_intersect($segments, self::KEY_SEGMENTS) !== [];
    }

    private function looksLikeSecret(string $value, string $key): bool
    {
        $lower = strtolower($value);

        return !in_array($lower, self::PLACEHOLDER_VALUES, true)
            && $lower !== strtolower($key)
            && !preg_match('/\s|\||x{4,}|\*{3,}|\.{3}|[<>]|^[@$]|\$\{|\{\{|%[sd]|env\(|getenv|process\.env|^https?:\/\//i', $value)
            && !preg_match('/^(.)\1+$|^(?:your|my|seu|sua)[_\-]|^\+|\+$/i', $value)
            && !preg_match('/^[a-z_]+(?:\.[a-z_]+)+$|^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$|^(?:\p{Lu}\p{Ll}+)+$/u', $value)
            && !preg_match('/^[\w.\/\-]+\.(?:pem|key|crt|json|p12|txt|php|js)$/i', $value);
    }
}
