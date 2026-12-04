<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Detectors;

use Lvmorales1\PrivacyScanner\Enums\FindingType;
use Lvmorales1\PrivacyScanner\Enums\Severity;
use Lvmorales1\PrivacyScanner\Finding;

final class SensitiveFileDetector implements DetectorInterface
{
    private const RULES = [
        ['/^\.env(?:\.(?!example$|sample$|dist$|template$)[\w.\-]+)?$/i', 'env_file', 'Environment File', 7],
        ['/\.(?:p12|pfx|jks|keystore)$/i', 'keystore_file', 'Certificate Key Store', 8],
        ['/^id_(?:rsa|dsa|ecdsa|ed25519)$/', 'private_key_file', 'SSH Private Key File', 10],
        ['/^(?:\.htpasswd|\.git-credentials|\.netrc|\.pgpass)$/', 'credentials_file', 'Credentials File', 8],
    ];

    public function detect(string $filePath, string $content): array
    {
        $basename = basename($filePath);

        foreach (self::RULES as [$pattern, $category, $label, $score]) {
            if (preg_match($pattern, $basename)) {
                return [new Finding(
                    file: $filePath,
                    line: 0,
                    type: FindingType::Secret,
                    category: $category,
                    label: $label,
                    masked: $basename,
                    riskScore: $score,
                    severity: Severity::fromScore($score),
                )];
            }
        }

        return [];
    }
}
