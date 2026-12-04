<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Scanner;

use Lvmorales1\PrivacyScanner\Config\ScanConfig;
use Lvmorales1\PrivacyScanner\Detectors\DetectorInterface;
use Lvmorales1\PrivacyScanner\Enums\FindingType;
use Lvmorales1\PrivacyScanner\Enums\Severity;
use Lvmorales1\PrivacyScanner\Finding;
use RuntimeException;
use Symfony\Component\Finder\Finder;
use Symfony\Component\Finder\SplFileInfo;

final class FileScanner
{
    private const EXCLUDED_DIRS = [
        'vendor',
        'node_modules',
        '.git',
        'storage',
        'bootstrap/cache',
        '.cache',
        'cache',
        'tmp',
        'temp',
        'dist',
        'build',
        '.next',
        '.nuxt',
    ];

    private const EXCLUDED_FILES = ['package-lock.json', 'pnpm-lock.yaml'];

    private const EXCLUDED_EXTENSIONS = [
        'lock', 'log',
        'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'webp',
        'pdf', 'zip', 'gz', 'tar', 'rar', '7z',
        'woff', 'woff2', 'ttf', 'eot',
        'mp4', 'mp3', 'avi', 'mov',
        'exe', 'bin', 'so', 'dll',
    ];

    private const MAX_FILE_SIZE = 5 * 1024 * 1024;

    private const BULK_THRESHOLD = 20;

    private const BULK_RISK_SCORE = 8;

    /** @param DetectorInterface[] $detectors */
    public function __construct(
        private readonly array $detectors,
        private readonly ScanConfig $config = new ScanConfig(),
    ) {}

    public function scan(string $path): ScanResult
    {
        $result = new ScanResult();

        if (is_file($path)) {
            $this->processFile(basename($path), (string) file_get_contents($path), $result);
            return $result;
        }

        foreach ($this->listFiles($path) as $relativePath) {
            $realPath = $path . DIRECTORY_SEPARATOR . $relativePath;

            if ($this->isExcluded($path, $relativePath) || is_link($realPath) || !is_file($realPath) || filesize($realPath) > self::MAX_FILE_SIZE) {
                continue;
            }

            $this->processFile($relativePath, (string) file_get_contents($realPath), $result);
        }

        return $result;
    }

    public function scanStaged(string $path): ScanResult
    {
        $root = trim($this->git(['rev-parse', '--show-toplevel'], $path) ?? '');

        if ($root === '') {
            throw new RuntimeException(sprintf('Not a git repository: %s', $path));
        }

        $result = new ScanResult();
        $staged = $this->git(['diff', '--cached', '--name-only', '-z', '--diff-filter=ACMR'], $root) ?? '';

        foreach (array_filter(explode("\0", $staged)) as $relativePath) {
            if ($this->isExcluded($root, $relativePath)) {
                continue;
            }

            $content = $this->git(['show', ':' . $relativePath], $root);

            if ($content !== null && strlen($content) <= self::MAX_FILE_SIZE) {
                $this->processFile($relativePath, $content, $result);
            }
        }

        return $result;
    }

    /** @return string[] */
    private function listFiles(string $path): array
    {
        $tracked = $this->git(['ls-files', '-z', '--cached', '--others', '--exclude-standard'], $path);

        if ($tracked !== null) {
            return array_unique(array_filter(explode("\0", $tracked)));
        }

        $finder = (new Finder())
            ->files()
            ->in($path)
            ->exclude(self::EXCLUDED_DIRS)
            ->ignoreDotFiles(false)
            ->ignoreVCSIgnored(true);

        return array_map(static fn(SplFileInfo $file): string => $file->getRelativePathname(), iterator_to_array($finder, false));
    }

    /** @param string[] $args */
    private function git(array $args, string $cwd): ?string
    {
        $process = @proc_open(['git', ...$args], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $cwd);

        if (!is_resource($process)) {
            return null;
        }

        $output = stream_get_contents($pipes[1]);
        stream_get_contents($pipes[2]);

        return proc_close($process) === 0 ? $output : null;
    }

    private function processFile(string $displayPath, string $content, ScanResult $result): void
    {
        $result->incrementFilesScanned();

        if (str_contains(substr($content, 0, 8000), "\0")) {
            $content = '';
        }

        $findings = [];

        foreach ($this->detectors as $detector) {
            foreach ($detector->detect($displayPath, $content) as $finding) {
                if (!$this->config->isRuleIgnored($finding->category)) {
                    $findings[] = $finding;
                }
            }
        }

        $result->addFindings($this->groupBulkPersonalData($findings));
    }

    /**
     * @param Finding[] $findings
     * @return Finding[]
     */
    private function groupBulkPersonalData(array $findings): array
    {
        $byCategory = [];

        foreach ($findings as $index => $finding) {
            if ($finding->type === FindingType::PersonalData) {
                $byCategory[$finding->category][$index] = $finding;
            }
        }

        foreach ($byCategory as $group) {
            if (count($group) <= self::BULK_THRESHOLD) {
                continue;
            }

            $first = reset($group);
            $findings = array_diff_key($findings, $group);
            $findings[] = new Finding(
                file: $first->file,
                line: $first->line,
                type: FindingType::PersonalData,
                category: 'bulk_personal_data',
                label: 'Bulk Personal Data',
                masked: sprintf('%d × %s, e.g. %s', count($group), $first->label, $first->masked),
                riskScore: self::BULK_RISK_SCORE,
                severity: Severity::fromScore(self::BULK_RISK_SCORE),
            );
        }

        return array_values($findings);
    }

    private function isExcluded(string $root, string $relativePath): bool
    {
        $absolutePath = $root . '/' . $relativePath;
        $baseDir = $this->config->baseDir;
        $configPath = $baseDir !== null && str_starts_with($absolutePath, $baseDir . '/')
            ? substr($absolutePath, strlen($baseDir) + 1)
            : $relativePath;

        foreach (self::EXCLUDED_DIRS as $dir) {
            if (str_starts_with($relativePath, "$dir/") || str_contains($relativePath, "/$dir/")) {
                return true;
            }
        }

        return $this->config->isExcluded($configPath)
            || in_array(basename($relativePath), self::EXCLUDED_FILES, true)
            || in_array(strtolower(pathinfo($relativePath, PATHINFO_EXTENSION)), self::EXCLUDED_EXTENSIONS, true);
    }
}
