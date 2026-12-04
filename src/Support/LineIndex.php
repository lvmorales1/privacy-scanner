<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Support;

final class LineIndex
{
    /** @var int[] */
    private array $starts = [0];

    public function __construct(private readonly string $content)
    {
        $offset = 0;
        while (($pos = strpos($content, "\n", $offset)) !== false) {
            $this->starts[] = $offset = $pos + 1;
        }
    }

    public function lineAt(int $offset): int
    {
        $lo = 0;
        $hi = count($this->starts) - 1;

        while ($lo < $hi) {
            $mid = ($lo + $hi + 1) >> 1;
            if ($this->starts[$mid] <= $offset) {
                $lo = $mid;
            } else {
                $hi = $mid - 1;
            }
        }

        return $lo + 1;
    }

    public function text(int $line): string
    {
        $start = $this->starts[$line - 1] ?? null;

        if ($start === null) {
            return '';
        }

        $end = $this->starts[$line] ?? strlen($this->content) + 1;

        return rtrim(substr($this->content, $start, $end - $start - 1), "\r");
    }
}
