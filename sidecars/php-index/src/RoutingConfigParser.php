<?php

namespace Sastrike\PhpIndex;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Scalar;
use PhpParser\NodeFinder;

/**
 * Reads the route files a Laravel 11+ app names in bootstrap/app.php:
 *
 *   ->withRouting(web: __DIR__.'/../routes/web.php', api: __DIR__.'/../routes/api.php', apiPrefix: 'api')
 *
 * Laravel wraps the `web` file(s) in the 'web' middleware group and the `api` file(s) in the 'api'
 * group plus a URL prefix ('api' unless apiPrefix says otherwise). Emits one {"t":"route_file"} line
 * per file, with the file's path in the target, so the route paths can be completed later.
 *
 * Only named arguments are read, which is how every stock bootstrap/app.php passes them. A path or
 * prefix that is not statically known is left out or reported as null rather than guessed.
 */
final class RoutingConfigParser
{
    private const BOOTSTRAP_FILE = 'bootstrap/app.php';
    private const DEFAULT_API_PREFIX = 'api';

    /** The app's root inside the target, '' or ending in '/': what base_path() returns. */
    private readonly string $appRoot;

    public function __construct(private readonly mixed $out, private readonly string $relPath)
    {
        $this->appRoot = str_ends_with($relPath, self::BOOTSTRAP_FILE)
            ? substr($relPath, 0, -strlen(self::BOOTSTRAP_FILE))
            : '';
    }

    public function walk(array $stmts): void
    {
        if (!str_ends_with($this->relPath, self::BOOTSTRAP_FILE)) {
            return;
        }
        $calls = (new NodeFinder())->find($stmts, static fn (Node $n): bool => $n instanceof Expr\MethodCall
            && $n->name instanceof Node\Identifier && $n->name->toString() === 'withRouting');
        foreach ($calls as $call) {
            $this->emitRouteFiles($call);
        }
    }

    private function emitRouteFiles(Expr\MethodCall $call): void
    {
        $named = [];
        foreach ($call->args as $arg) {
            if ($arg instanceof Node\Arg && $arg->name !== null) {
                $named[$arg->name->toString()] = $arg->value;
            }
        }

        foreach ($this->routeFiles($named['web'] ?? null) as $file) {
            $this->emit($file, '', ['web'], $call);
        }

        $apiPrefix = self::DEFAULT_API_PREFIX;
        if (isset($named['apiPrefix'])) {
            $literal = Util::literalString($named['apiPrefix']);
            $apiPrefix = $literal === null ? null : trim($literal, '/');
        }
        foreach ($this->routeFiles($named['api'] ?? null) as $file) {
            $this->emit($file, $apiPrefix, ['api'], $call);
        }
    }

    /** @return string[] target-relative paths of the route file(s) an argument names */
    private function routeFiles(?Node $value): array
    {
        $nodes = [];
        if ($value instanceof Expr\Array_) {
            foreach ($value->items as $item) {
                if ($item !== null) {
                    $nodes[] = $item->value;
                }
            }
        } elseif ($value !== null) {
            $nodes[] = $value;
        }

        $files = [];
        foreach ($nodes as $node) {
            $absolute = $this->pathOf($node);
            $relative = $absolute === null ? null : self::normalize($absolute);
            if ($relative !== null && str_ends_with($relative, '.php')) {
                $files[] = $relative;
            }
        }
        return $files;
    }

    /**
     * A path expression as a string rooted at the target ('/' + path in the target), or null when
     * it is not statically known. Understands string literals, concatenation, __DIR__, dirname()
     * and base_path().
     */
    private function pathOf(Node $node): ?string
    {
        if ($node instanceof Scalar\String_) {
            return $node->value;
        }
        if ($node instanceof Scalar\MagicConst\Dir) {
            return '/' . $this->appRoot . 'bootstrap';
        }
        if ($node instanceof Expr\BinaryOp\Concat) {
            $left = $this->pathOf($node->left);
            $right = $this->pathOf($node->right);
            return $left === null || $right === null ? null : $left . $right;
        }
        if ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name) {
            $function = $node->name->toString();
            $first = ($node->args[0] ?? null) instanceof Node\Arg ? $node->args[0]->value : null;
            if ($function === 'dirname' && $first !== null && count($node->args) === 1) {
                $inner = $this->pathOf($first);
                return $inner === null ? null : dirname($inner);
            }
            if ($function === 'base_path') {
                $base = '/' . rtrim($this->appRoot, '/');
                if ($first === null) {
                    return $base;
                }
                $inner = $this->pathOf($first);
                return $inner === null ? null : rtrim($base, '/') . '/' . ltrim($inner, '/');
            }
        }
        return null;
    }

    /** '/backend/bootstrap/../routes/api.php' -> 'backend/routes/api.php'; null if it is not rooted or leaves the target. */
    private static function normalize(string $path): ?string
    {
        if (!str_starts_with($path, '/')) {
            return null;
        }
        $segments = [];
        foreach (explode('/', $path) as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }
            if ($segment === '..') {
                if ($segments === []) {
                    return null;
                }
                array_pop($segments);
                continue;
            }
            $segments[] = $segment;
        }
        return implode('/', $segments);
    }

    private function emit(string $routeFile, ?string $prefix, array $middleware, Node $call): void
    {
        Util::emit($this->out, [
            't' => 'route_file',
            'file' => $this->relPath,
            'line' => $call->getStartLine(),
            'route_file' => $routeFile,
            'prefix' => $prefix,
            'middleware' => $middleware,
        ]);
    }
}
