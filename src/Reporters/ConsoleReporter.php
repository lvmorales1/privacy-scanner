<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Reporters;

use Lvmorales1\PrivacyScanner\Enums\Severity;
use Lvmorales1\PrivacyScanner\Finding;
use Lvmorales1\PrivacyScanner\Scanner\ScanResult;
use Symfony\Component\Console\Output\OutputInterface;

final class ConsoleReporter implements ReporterInterface
{
    public function report(ScanResult $result, OutputInterface $output): void
    {
        $baselined = $result->getBaselinedCount() > 0 ? sprintf(' — %d baselined', $result->getBaselinedCount()) : '';

        if ($result->isEmpty()) {
            $output->writeln('<info>No issues found.</info>');
            $output->writeln('');
            $output->writeln(sprintf(
                'Scanned <comment>%d</comment> file(s)%s — Risk Score: <info>0/100</info>',
                $result->getFilesScanned(),
                $baselined,
            ));
            return;
        }

        foreach ($result->getFindings() as $finding) {
            $this->printFinding($finding, $output);
        }

        $output->writeln('Summary:');
        foreach ($result->summarizeByCategory() as $category => $row) {
            $output->writeln(sprintf(
                '  <fg=%s>%-8s</> %6d  %s (%s)',
                $this->color(Severity::from($row['severity'])),
                $row['severity'],
                $row['count'],
                $row['label'],
                $category,
            ));
        }
        $output->writeln('');

        $score = $result->getRiskScore();
        $scoreColor = $score >= 70 ? 'red' : ($score >= 40 ? 'yellow' : 'green');

        $output->writeln(sprintf(
            'Scanned <comment>%d</comment> file(s) — <comment>%d</comment> finding(s)%s — Risk Score: <fg=%s>%d/100</>',
            $result->getFilesScanned(),
            count($result->getFindings()),
            $baselined,
            $scoreColor,
            $score,
        ));
    }

    private function printFinding(Finding $finding, OutputInterface $output): void
    {
        $output->writeln(sprintf('<fg=%s>[%s]</> %s', $this->color($finding->severity), $finding->severity->value, $finding->label));
        $output->writeln(sprintf('File:  %s', $finding->file));
        $output->writeln($finding->line > 0 ? sprintf('Line:  %d', $finding->line) : 'Line:  (whole file)');
        $output->writeln(sprintf('Value: %s', $finding->masked));
        $output->writeln('');
    }

    private function color(Severity $severity): string
    {
        return match ($severity) {
            Severity::Low => 'green',
            Severity::Medium => 'yellow',
            Severity::High => 'red',
            Severity::Critical => 'magenta',
        };
    }
}
