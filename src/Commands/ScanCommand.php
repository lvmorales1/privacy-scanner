<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Commands;

use InvalidArgumentException;
use Lvmorales1\PrivacyScanner\Config\ScanConfig;
use Lvmorales1\PrivacyScanner\Detectors\PersonalDataDetector;
use Lvmorales1\PrivacyScanner\Detectors\SecretDetector;
use Lvmorales1\PrivacyScanner\Detectors\SensitiveFileDetector;
use Lvmorales1\PrivacyScanner\Reporters\ConsoleReporter;
use Lvmorales1\PrivacyScanner\Reporters\JsonReporter;
use Lvmorales1\PrivacyScanner\Reporters\ReporterInterface;
use Lvmorales1\PrivacyScanner\Scanner\Baseline;
use Lvmorales1\PrivacyScanner\Scanner\FileScanner;
use RuntimeException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

final class ScanCommand extends Command
{
    protected function configure(): void
    {
        $this
            ->setName('scan')
            ->setDescription('Scan a path for secrets and personal data')
            ->addArgument('path', InputArgument::REQUIRED, 'File or directory to scan')
            ->addOption('format', 'f', InputOption::VALUE_REQUIRED, 'Output format: console or json', 'console')
            ->addOption('baseline', 'b', InputOption::VALUE_REQUIRED, 'Ignore findings listed in this baseline file')
            ->addOption('generate-baseline', null, InputOption::VALUE_REQUIRED, 'Write all current findings to this baseline file')
            ->addOption('staged', null, InputOption::VALUE_NONE, 'Scan only the staged changes of the git repository (for pre-commit hooks)');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $path = $input->getArgument('path');
        $realPath = realpath($path);

        if ($realPath === false) {
            $output->writeln(sprintf('<error>Path not found: %s</error>', $path));
            return Command::FAILURE;
        }

        $config = ScanConfig::fromFile($this->findConfig(is_dir($realPath) ? $realPath : dirname($realPath)));

        $scanner = new FileScanner([
            new SecretDetector(),
            new PersonalDataDetector($config->ignoreEmailDomains),
            new SensitiveFileDetector(),
        ], $config);

        try {
            $result = $input->getOption('staged') ? $scanner->scanStaged($realPath) : $scanner->scan($realPath);
        } catch (RuntimeException $e) {
            $output->writeln(sprintf('<error>%s</error>', $e->getMessage()));
            return Command::FAILURE;
        }

        if ($target = $input->getOption('generate-baseline')) {
            Baseline::write($result, $target);
            $output->writeln(sprintf('<info>Baseline with %d finding(s) written to %s</info>', count($result->getFindings()), $target));
            return Command::SUCCESS;
        }

        if ($baselinePath = $input->getOption('baseline') ?? $config->baseline) {
            try {
                $result->removeBaselined(Baseline::fromFile($baselinePath));
            } catch (InvalidArgumentException $e) {
                $output->writeln(sprintf('<error>%s</error>', $e->getMessage()));
                return Command::FAILURE;
            }
        }

        $this->resolveReporter($input->getOption('format'))->report($result, $output);

        return $result->hasFailingFindings($config) ? Command::FAILURE : Command::SUCCESS;
    }

    private function findConfig(string $dir): string
    {
        while (!is_file("$dir/privacy-scan.json") && !file_exists("$dir/.git") && dirname($dir) !== $dir) {
            $dir = dirname($dir);
        }

        return is_file("$dir/privacy-scan.json") ? "$dir/privacy-scan.json" : getcwd() . '/privacy-scan.json';
    }

    private function resolveReporter(string $format): ReporterInterface
    {
        return match ($format) {
            'json'  => new JsonReporter(),
            default => new ConsoleReporter(),
        };
    }
}
