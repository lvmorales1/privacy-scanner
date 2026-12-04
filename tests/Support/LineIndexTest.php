<?php

declare(strict_types=1);

namespace Lvmorales1\PrivacyScanner\Tests\Support;

use Lvmorales1\PrivacyScanner\Support\LineIndex;
use PHPUnit\Framework\TestCase;

final class LineIndexTest extends TestCase
{
    public function test_maps_offsets_to_line_numbers(): void
    {
        $index = new LineIndex("first\nsecond\n\nfourth");

        $this->assertSame(1, $index->lineAt(0));
        $this->assertSame(1, $index->lineAt(5));
        $this->assertSame(2, $index->lineAt(6));
        $this->assertSame(3, $index->lineAt(13));
        $this->assertSame(4, $index->lineAt(14));
    }

    public function test_returns_line_text_without_line_endings(): void
    {
        $index = new LineIndex("first\r\nsecond\nthird");

        $this->assertSame('first', $index->text(1));
        $this->assertSame('second', $index->text(2));
        $this->assertSame('third', $index->text(3));
        $this->assertSame('', $index->text(4));
    }
}
