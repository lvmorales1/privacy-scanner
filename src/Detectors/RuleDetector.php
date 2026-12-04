<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Detectors;

use Lvmorales1\PrivacyScanner\Rules\RuleInterface;
use Lvmorales1\PrivacyScanner\Support\LineIndex;

abstract class RuleDetector implements DetectorInterface
{
    /** @return RuleInterface[] */
    abstract protected function getRules(): array;

    public function detect(string $filePath, string $content): array
    {
        $index = new LineIndex($content);
        $findings = [];

        foreach ($this->getRules() as $rule) {
            foreach ($rule->match($content) as $match) {
                $line = $index->lineAt($match['offset']);

                if (preg_match('/privacy-scan:ignore(?!-next-line)/', $index->text($line))
                    || ($line > 1 && str_contains($index->text($line - 1), 'privacy-scan:ignore-next-line'))
                ) {
                    continue;
                }

                $findings[$rule->getCategory() . "\0" . $line . "\0" . $match['value']] ??= $rule->createFinding($filePath, $line, $match['value']);
            }
        }

        usort($findings, static fn($a, $b) => $a->line <=> $b->line);

        return $findings;
    }
}
