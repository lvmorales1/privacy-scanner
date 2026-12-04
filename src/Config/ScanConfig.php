<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Config;

use Lvmorales1\PrivacyScanner\Enums\Severity;
use Lvmorales1\PrivacyScanner\Finding;

final class ScanConfig
{
    public readonly Severity $failOnSeverity;

    /** @var string[] */
    private array $excludePatterns;

    /**
     * @param string[] $excludePaths
     * @param string[] $ignoreRules
     * @param string[] $ignoreEmailDomains
     */
    public function __construct(
        public readonly int $failOnScore = 1,
        string $failOnSeverity = 'LOW',
        public readonly array $excludePaths = [],
        public readonly array $ignoreRules = [],
        public readonly array $ignoreEmailDomains = [],
        public readonly ?string $baseline = null,
        public readonly ?string $baseDir = null,
    ) {
        $this->failOnSeverity = Severity::fromString($failOnSeverity);
        $this->excludePatterns = array_map(self::globToRegex(...), $excludePaths);
    }

    public static function fromFile(string $path): self
    {
        if (!file_exists($path)) {
            return new self();
        }

        $data = json_decode(file_get_contents($path), true) ?? [];

        return new self(
            failOnScore:        (int) ($data['fail_on_score'] ?? 1),
            failOnSeverity:     (string) ($data['fail_on_severity'] ?? 'LOW'),
            excludePaths:       (array) ($data['exclude_paths'] ?? []),
            ignoreRules:        (array) ($data['ignore_rules'] ?? []),
            ignoreEmailDomains: (array) ($data['ignore_email_domains'] ?? []),
            baseline:           isset($data['baseline']) ? dirname($path) . '/' . $data['baseline'] : null,
            baseDir:            dirname(realpath($path)),
        );
    }

    public function isExcluded(string $relativePath): bool
    {
        foreach ($this->excludePatterns as $pattern) {
            if (preg_match($pattern, $relativePath)) {
                return true;
            }
        }

        return false;
    }

    public function isRuleIgnored(string $category): bool
    {
        return in_array($category, $this->ignoreRules, true);
    }

    public function isFailing(Finding $finding): bool
    {
        return $finding->riskScore >= $this->failOnScore
            && $finding->severity->level() >= $this->failOnSeverity->level();
    }

    private static function globToRegex(string $glob): string
    {
        $glob = preg_replace('#^\./#', '', trim($glob));
        $anchored = str_contains(trim($glob, '/'), '/');
        $regex = strtr(preg_quote(trim($glob, '/'), '#'), ['\*\*/' => '(?:.*/)?', '\*\*' => '.*', '\*' => '[^/]*', '\?' => '[^/]']);

        return $anchored ? "#^{$regex}(?:/|$)#" : "#(?:^|/){$regex}(?:/|$)#";
    }
}
