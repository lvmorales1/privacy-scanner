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
}
