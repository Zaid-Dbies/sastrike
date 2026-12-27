<?php

namespace Sastrike\PhpIndex;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Scalar;

/**
 * Small stateless helpers shared by the Indexer, RouteParser and MiddlewareParser.
 * Kept dependency-free (no nikic-specific pretty printer) so it is cheap for 3k files.
 */
final class Util
{
    /** Best-effort literal string from a scalar/const expr; null if not statically known. */
    public static function literalString(?Node $node): ?string
    {
        if ($node === null) {
            return null;
        }
        if ($node instanceof Scalar\String_) {
            return $node->value;
        }
        if ($node instanceof Expr\ClassConstFetch && $node->name instanceof Node\Identifier && $node->name->toString() === 'class') {
            return self::nameOf($node->class);
        }
        if ($node instanceof Expr\BinaryOp\Concat) {
            $l = self::literalString($node->left);
            $r = self::literalString($node->right);
            if ($l !== null && $r !== null) {
                return $l . $r;
            }
            return null;
        }
        return null;
    }

    /** Name text from a Name node, Identifier, or class-like expr. */
    public static function nameOf($node): ?string
    {
        if ($node instanceof Node\Name) {
            return $node->toString();
        }
        if ($node instanceof Node\Identifier) {
            return $node->toString();
        }
        if ($node instanceof Expr\ClassConstFetch) {
            return self::literalString($node);
        }
        if (is_string($node)) {
            return $node;
        }
        return null;
    }

    /** Extract an array of strings from an Array_ literal (skips items that aren't static strings). */
    public static function stringArray(?Node $node): array
    {
        $out = [];
        if ($node instanceof Expr\Array_) {
            foreach ($node->items as $item) {
                if ($item === null) {
                    continue;
                }
                $v = self::literalString($item->value);
                if ($v !== null) {
                    $out[] = $v;
                } elseif ($item->value instanceof Expr\Array_) {
                    // Nested arrays (e.g. middleware groups) — flatten one level.
                    $out = array_merge($out, self::stringArray($item->value));
                }
            }
        } elseif (($v = self::literalString($node)) !== null) {
            $out[] = $v;
        }
        return $out;
    }

    /** Args to a comma-joined summary, truncated to 200 chars (dump.php ref args_summary). */
    public static function argsSummary(array $args, string $src): string
    {
        if (empty($args)) {
            return '';
        }
        $first = $args[0];
        if (!($first instanceof Node\Arg)) {
            return '';
        }
        $text = self::snippetOf($first->value, $src, 200);
        return mb_substr($text, 0, 200);
    }

    /** The arguments after the first as source text, joined by ", " and truncated to 200 chars. */
    public static function argsRest(array $args, string $src): string
    {
        $parts = [];
        foreach (array_slice($args, 1) as $arg) {
            $parts[] = $arg instanceof Node\Arg ? self::snippetOf($arg->value, $src, 200) : '...';
        }
        return mb_substr(implode(', ', $parts), 0, 200);
    }

    /** Raw source snippet for a node (single or multi-line), truncated. */
    public static function snippetOf(?Node $node, string $src, int $max = 1000): string
    {
        if ($node === null) {
            return '';
        }
        $start = $node->getStartFilePos();
        $end = $node->getEndFilePos();
        if ($start === -1 || $end === -1 || $end < $start) {
            return '';
        }
        $len = min($end - $start + 1, $max * 4);
        $text = substr($src, $start, $len);
        $text = preg_replace('/\s+/', ' ', trim($text));
        return mb_substr($text, 0, $max);
    }

    /** Line-start byte offsets so we can compute a 1-based column from a file byte offset. */
    public static function lineOffsets(string $src): array
    {
        $offsets = [0];
        $len = strlen($src);
        for ($i = 0; $i < $len; $i++) {
            if ($src[$i] === "\n") {
                $offsets[] = $i + 1;
            }
        }
        return $offsets;
    }

    public static function columnFor(array $lineOffsets, int $line, int $filePos): ?int
    {
        if ($filePos < 0 || $line < 1 || $line > count($lineOffsets)) {
            return null;
        }
        $start = $lineOffsets[$line - 1];
        $col = $filePos - $start + 1;
        return $col > 0 ? $col : null;
    }

    public static function relPath(string $root, string $abs): string
    {
        $root = rtrim($root, '/');
        if (str_starts_with($abs, $root . '/')) {
            return substr($abs, strlen($root) + 1);
        }
        return ltrim($abs, '/');
    }

    /** Write one JSON line to a stream, flushing nothing implicitly (caller streams). */
    public static function emit($stream, array $data): void
    {
        fwrite($stream, json_encode($data, JSON_UNESCAPED_SLASHES) . "\n");
    }
}
