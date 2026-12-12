<?php

namespace Foo;

class Bar
{
    public static function noop(): void
    {
        // vendor code; should never be read for content, only counted.
    }
}
