<?php

namespace Sastrike\PhpIndex;

use PhpParser\Node;
use PhpParser\Node\Expr;

/**
 * Matches AST call sites against the pattern table generated from
 * src/sastrike/engine/php/patterns.py (sidecars/php-index/patterns.json).
 * Keeps ONE source of truth for pattern ids between the Python and PHP sides.
 */
final class PatternMatcher
{
    /** @var array<int,array> */
    private array $patterns;

    public function __construct(string $patternsJsonPath)
    {
        $raw = file_get_contents($patternsJsonPath);
        $this->patterns = json_decode($raw, true) ?: [];
    }

    /**
     * @return array<int,array> matches for a bare function call, e.g. exec(...), request(...)
     */
    public function matchCall(string $funcName): array
    {
        $name = ltrim($funcName, '\\');
        $out = [];
        foreach ($this->patterns as $p) {
            $m = $p['match'];
            if ($m['type'] === 'call' && in_array($name, $m['names'], true)) {
                $out[] = $p;
            }
        }
        return $out;
    }

    /** @return array<int,array> matches for Class::method(...) */
    public function matchStaticCall(string $className, string $methodName): array
    {
        $short = self::shortName($className);
        $out = [];
        foreach ($this->patterns as $p) {
            $m = $p['match'];
            if ($m['type'] === 'static_call' && strcasecmp($m['class'], $short) === 0 && in_array($methodName, $m['methods'], true)) {
                $out[] = $p;
            }
        }
        return $out;
    }

    /** @return array<int,array> matches for ->method(...) on any receiver (heuristic — no type resolution) */
    public function matchMethodCall(string $methodName): array
    {
        $out = [];
        foreach ($this->patterns as $p) {
            $m = $p['match'];
            if ($m['type'] === 'method_call' && in_array($methodName, $m['methods'], true)) {
                $out[] = $p;
            }
        }
        return $out;
    }

    /** @return array<int,array> matches for $_GET / $_POST / ... */
    public function matchSuperglobal(string $varName): array
    {
        $out = [];
        foreach ($this->patterns as $p) {
            $m = $p['match'];
            if ($m['type'] === 'superglobal' && in_array($varName, $m['names'], true)) {
                $out[] = $p;
            }
        }
        return $out;
    }

    public static function shortName(string $fqcn): string
    {
        $fqcn = ltrim($fqcn, '\\');
        $pos = strrpos($fqcn, '\\');
        return $pos === false ? $fqcn : substr($fqcn, $pos + 1);
    }
}
