<?php
/**
 * Sastrike Blade sidecar — compiles every .blade.php (for a durable compiled artifact under
 * /out/blade/<path>.php) and emits {"t":"symbol",kind:"view"} + {"t":"taint"} JSON lines to
 * /out/blade.jsonl, scanning the ORIGINAL blade source for echo/directive taint. Scanning the
 * source directly (rather than the compiled output + a line map) gives exact Blade line numbers
 * for free, which is what every taint node must report.
 *
 * Usage: php blade.php --root=/target --out=/out [--files=/out/blade_files.txt]
 */

declare(strict_types=1);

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
$outDir = rtrim($args['out'] ?? '/out', '/');
$filesList = $args['files'] ?? null;

// Prefer the TARGET's own illuminate/view so compiled directives match its Laravel version.
$targetAutoload = $root . '/vendor/autoload.php';
$targetHasBlade = file_exists($root . '/vendor/illuminate/view/Compilers/BladeCompiler.php');
if ($targetHasBlade) {
    require $targetAutoload;
    $compilerSource = 'target';
} else {
    require __DIR__ . '/vendor/autoload.php';
    $compilerSource = 'sidecar';
}

@mkdir($outDir . '/blade', 0777, true);
$jsonlPath = $outDir . '/blade.jsonl';
$out = fopen($jsonlPath, 'w');
if ($out === false) {
    fwrite(STDERR, "sastrike-blade: cannot open output {$jsonlPath}\n");
    exit(2);
}

function emitLine($stream, array $data): void
{
    fwrite($stream, json_encode($data, JSON_UNESCAPED_SLASHES) . "\n");
}

function relPath(string $root, string $abs): string
{
    $root = rtrim($root, '/');
    if (str_starts_with($abs, $root . '/')) {
        return substr($abs, strlen($root) + 1);
    }
    return ltrim($abs, '/');
}

/** @return string[] absolute paths */
function findBladeFiles(string $root): array
{
    $out = [];
    $rii = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)
    );
    foreach ($rii as $file) {
        $path = $file->getPathname();
        if (str_contains($path, '/vendor/') || str_contains($path, '/node_modules/') || str_contains($path, '/storage/')) {
            continue;
        }
        if (str_ends_with($path, '.blade.php')) {
            $out[] = $path;
        }
    }
    return $out;
}

function lineOfOffset(string $src, int $offset): int
{
    return substr_count($src, "\n", 0, max(0, $offset)) + 1;
}

function viewNameFor(string $rel): string
{
    $p = $rel;
    foreach (['resources/views/'] as $prefix) {
        if (str_starts_with($p, $prefix)) {
            $p = substr($p, strlen($prefix));
            break;
        }
    }
    $p = preg_replace('/\.blade\.php$/', '', $p);
    return str_replace('/', '.', $p);
}

/** Find [start,end) byte spans of <script>...</script> blocks. */
function scriptSpans(string $src): array
{
    $spans = [];
    if (preg_match_all('/<script\b[^>]*>.*?<\/script>/is', $src, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[0] as [$text, $offset]) {
            $spans[] = [$offset, $offset + strlen($text)];
        }
    }
    return $spans;
}

function inSpans(int $offset, array $spans): bool
{
    foreach ($spans as [$s, $e]) {
        if ($offset >= $s && $offset < $e) {
            return true;
        }
    }
    return false;
}

$files = [];
if ($filesList !== null && is_file($filesList)) {
    foreach (file($filesList, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $rel) {
        $rel = trim($rel);
        if ($rel === '') continue;
        $files[] = str_starts_with($rel, '/') ? $rel : $root . '/' . $rel;
    }
} else {
    $files = findBladeFiles($root);
}

$filesystem = new \Illuminate\Filesystem\Filesystem();
$cachePath = sys_get_temp_dir() . '/sastrike-blade-cache-' . getmypid();
@mkdir($cachePath, 0777, true);
$compiler = new \Illuminate\View\Compilers\BladeCompiler($filesystem, $cachePath);

$compiledCount = 0;
$errorCount = 0;

foreach ($files as $abs) {
    $rel = relPath($root, $abs);
    $src = @file_get_contents($abs);
    if ($src === false) {
        emitLine($out, ['t' => 'error', 'file' => $rel, 'message' => 'unreadable file']);
        $errorCount++;
        continue;
    }

    try {
        $compiled = $compiler->compileString($src);
        $destPath = $outDir . '/blade/' . $rel . '.php';
        @mkdir(dirname($destPath), 0777, true);
        file_put_contents($destPath, $compiled);
        $compiledCount++;
    } catch (\Throwable $e) {
        emitLine($out, ['t' => 'error', 'file' => $rel, 'message' => 'compile: ' . $e->getMessage()]);
        $errorCount++;
        // still attempt the source scan below — echo detection does not need the compiled output.
    }

    $spans = scriptSpans($src);
    $escapedEchos = [];
    $rawEchos = [];
    $includes = [];
    $components = [];
    $directives = [];
    $phpBlocks = [];

    // @php ... @endphp
    if (preg_match_all('/@php\b(.*?)@endphp/is', $src, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[0] as [$text, $offset]) {
            $line = lineOfOffset($src, $offset);
            $phpBlocks[] = $line;
            emitLine($out, [
                't' => 'taint', 'role' => 'source', 'sub_kind' => 'deserialized', 'file' => $rel,
                'line' => $line, 'col' => null,
                'snippet' => mb_substr(trim(preg_replace('/\s+/', ' ', $text)), 0, 300),
                'pattern_id' => 'blade.php_block', 'confidence' => 'low', 'symbol_qn' => 'view:' . viewNameFor($rel),
                'attrs' => ['note' => 'raw @php block — arbitrary PHP inside a view'],
            ]);
        }
    }

    // raw echo {!! ... !!}
    if (preg_match_all('/\{!!\s*(.*?)\s*!!\}/s', $src, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[0] as $i => [$text, $offset]) {
            $line = lineOfOffset($src, $offset);
            $expr = trim($m[1][$i][0]);
            $rawEchos[] = ['line' => $line, 'expr' => $expr];
            emitLine($out, [
                't' => 'taint', 'role' => 'sink', 'sub_kind' => 'raw_html', 'file' => $rel,
                'line' => $line, 'col' => null, 'snippet' => mb_substr($text, 0, 300),
                'pattern_id' => 'blade.raw_echo', 'confidence' => 'high', 'symbol_qn' => 'view:' . viewNameFor($rel),
                'attrs' => ['escaped' => false, 'expr' => $expr, 'category' => 'xss', 'cwe' => 'CWE-79'],
            ]);
        }
    }

    // escaped echo {{ ... }} (skip {{-- comments --}})
    if (preg_match_all('/\{\{(?!--)\s*(.*?)\s*\}\}/s', $src, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[0] as $i => [$text, $offset]) {
            $line = lineOfOffset($src, $offset);
            $expr = trim($m[1][$i][0]);
            $inScript = inSpans($offset, $spans);
            $escapedEchos[] = ['line' => $line, 'expr' => $expr];
            if ($inScript) {
                emitLine($out, [
                    't' => 'taint', 'role' => 'sink', 'sub_kind' => 'raw_html', 'file' => $rel,
                    'line' => $line, 'col' => null, 'snippet' => mb_substr($text, 0, 300),
                    'pattern_id' => 'blade.script_echo', 'confidence' => 'low', 'symbol_qn' => 'view:' . viewNameFor($rel),
                    'attrs' => ['escaped' => true, 'context' => 'js', 'expr' => $expr, 'category' => 'xss', 'cwe' => 'CWE-79'],
                ]);
            } else {
                emitLine($out, [
                    't' => 'taint', 'role' => 'sink', 'sub_kind' => 'escaped_html', 'file' => $rel,
                    'line' => $line, 'col' => null, 'snippet' => mb_substr($text, 0, 300),
                    'pattern_id' => 'blade.escaped_echo', 'confidence' => 'high', 'symbol_qn' => 'view:' . viewNameFor($rel),
                    'attrs' => ['escaped' => true, 'expr' => $expr],
                ]);
            }
        }
    }

    if (preg_match_all('/@include(?:If|When|First)?\(\s*[\'"]([^\'"]+)[\'"]/', $src, $m)) {
        $includes = array_values(array_unique($m[1]));
    }
    if (preg_match_all('/<x-([\w.:-]+)/', $src, $m)) {
        $components = array_values(array_unique($m[1]));
    }
    if (preg_match_all('/@component\(\s*[\'"]([^\'"]+)[\'"]/', $src, $m)) {
        $components = array_values(array_unique(array_merge($components, $m[1])));
    }
    if (preg_match_all('/@(\w+)/', $src, $m)) {
        $exclude = ['php', 'endphp'];
        $directives = array_values(array_unique(array_filter($m[1], fn($d) => !in_array($d, $exclude, true))));
    }

    emitLine($out, [
        't' => 'symbol',
        'kind' => 'view',
        'name' => viewNameFor($rel),
        'qualified_name' => 'view:' . viewNameFor($rel),
        'file' => $rel,
        'start_line' => 1,
        'end_line' => substr_count($src, "\n") + 1,
        'parent_qn' => null,
        'signature' => null,
        'modifiers' => [],
        'attrs' => [
            'escaped_echos' => $escapedEchos,
            'raw_echos' => $rawEchos,
            'includes' => $includes,
            'components' => $components,
            'directives_used' => $directives,
            'php_blocks' => $phpBlocks,
            'compiler_source' => $compilerSource,
        ],
    ]);
}

fflush($out);
fclose($out);
fwrite(STDERR, "sastrike-blade: compiled {$compiledCount} views ({$errorCount} errors) using {$compilerSource} illuminate/view -> {$jsonlPath}\n");
