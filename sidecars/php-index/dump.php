<?php
/**
 * Sastrike PHP sidecar — symbol/reference/taint/route/middleware/route_file dump.
 *
 * Usage: php dump.php --root=/target --files=/out/files.txt --out=/out/dump.jsonl
 *
 * Streams one JSON object per line to --out. Never accumulates whole-project state: each file's
 * AST is discarded after it is visited, so this handles thousands of files in one process.
 */

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Sastrike\PhpIndex\Indexer;
use Sastrike\PhpIndex\MiddlewareParser;
use Sastrike\PhpIndex\PatternMatcher;
use Sastrike\PhpIndex\RouteParser;
use Sastrike\PhpIndex\RoutingConfigParser;
use Sastrike\PhpIndex\Util;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\ParserFactory;

function parseArgs(array $argv): array
{
    $out = [];
    foreach ($argv as $arg) {
        if (str_starts_with($arg, '--') && str_contains($arg, '=')) {
            [$k, $v] = explode('=', substr($arg, 2), 2);
            $out[$k] = $v;
        }
    }
    return $out;
}

$args = parseArgs($argv);
$root = rtrim($args['root'] ?? '/target', '/');
$filesList = $args['files'] ?? null;
$outPath = $args['out'] ?? '/out/dump.jsonl';

if ($filesList === null || !is_file($filesList)) {
    fwrite(STDERR, "sastrike-php-index: --files list not found: {$filesList}\n");
    exit(2);
}

$out = fopen($outPath, 'w');
if ($out === false) {
    fwrite(STDERR, "sastrike-php-index: cannot open --out for writing: {$outPath}\n");
    exit(2);
}

$patterns = new PatternMatcher(__DIR__ . '/patterns.json');
$parser = (new ParserFactory())->createForNewestSupportedVersion();

$lines = file($filesList, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
$count = 0;
$errors = 0;

foreach ($lines as $rel) {
    $rel = trim($rel);
    if ($rel === '') {
        continue;
    }
    $abs = str_starts_with($rel, '/') ? $rel : $root . '/' . $rel;
    $relForOutput = str_starts_with($rel, '/') ? Util::relPath($root, $rel) : $rel;

    $code = @file_get_contents($abs);
    if ($code === false) {
        Util::emit($out, ['t' => 'error', 'file' => $relForOutput, 'message' => 'unreadable file']);
        $errors++;
        continue;
    }

    try {
        $ast = $parser->parse($code);
        if ($ast === null) {
            throw new \RuntimeException('empty AST');
        }

        $nameResolver = new NameResolver(null, ['preserveOriginalNames' => true, 'replaceNodes' => false]);
        $indexer = new Indexer($out, $relForOutput, $code, $patterns);

        $traverser = new NodeTraverser();
        $traverser->addVisitor($nameResolver);
        $traverser->addVisitor($indexer);
        $traverser->traverse($ast);

        if (str_contains($relForOutput, 'routes/') || str_ends_with($relForOutput, '/routes.php')) {
            $rp = new RouteParser($out, $relForOutput, $code);
            $rp->walkStmts($ast);
        }
        if (str_ends_with($relForOutput, 'bootstrap/app.php') || str_ends_with($relForOutput, 'Http/Kernel.php')) {
            $mp = new MiddlewareParser($out, $relForOutput);
            $mp->walk($ast);
        }
        if (str_ends_with($relForOutput, 'bootstrap/app.php')) {
            $rc = new RoutingConfigParser($out, $relForOutput);
            $rc->walk($ast);
        }
    } catch (\Throwable $e) {
        Util::emit($out, ['t' => 'error', 'file' => $relForOutput, 'message' => $e->getMessage()]);
        $errors++;
    }

    $count++;
    unset($ast, $code);
    if ($count % 200 === 0) {
        fflush($out);
    }
}

fflush($out);
fclose($out);
fwrite(STDERR, "sastrike-php-index: dumped {$count} files ({$errors} parse errors) -> {$outPath}\n");
