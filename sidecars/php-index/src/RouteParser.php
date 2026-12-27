<?php

namespace Sastrike\PhpIndex;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;

/**
 * Walks routes/*.php looking for `Route::...` fluent chains (verb calls, ->group(), ->middleware(),
 * ->prefix(), ->name(), ->domain(), ->where(), ->controller(), resource/apiResource/singleton, view/
 * redirect/fallback) including nested groups and array-config groups. Emits {"t":"route"} lines.
 *
 * Heuristic, not a full Laravel router: it does not execute code, so dynamically built paths/handlers
 * that aren't literal are recorded with a best-effort string ('?dynamic').
 */
final class RouteParser
{
    private const VERBS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'any'];

    public function __construct(
        private readonly mixed $out,
        private readonly string $relPath,
        private readonly string $src,
    ) {
    }

    public function walkStmts(array $stmts, array $ctx = []): void
    {
        $ctx += ['prefix' => '', 'middleware' => [], 'name' => '', 'domain' => null, 'controller' => null, 'namespace' => ''];
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Stmt\Expression) {
                $this->walkExpr($stmt->expr, $ctx);
            } elseif ($stmt instanceof Stmt\If_ || $stmt instanceof Stmt\Foreach_ || $stmt instanceof Stmt\Block) {
                // best-effort: descend into simple control structures wrapping route defs
                foreach (($stmt->stmts ?? []) as $s) {
                    $this->walkStmts([$s], $ctx);
                }
            }
        }
    }

    private function walkExpr(Node $expr, array $ctx): void
    {
        $calls = [];
        $base = $this->collectChain($expr, $calls);
        if ($base === null || !($base instanceof Expr\StaticCall)) {
            return;
        }
        $class = $base->class instanceof Node\Name ? $base->class->toString() : '';
        if (PatternMatcher::shortName($class) !== 'Route') {
            return;
        }
        $baseMethod = $base->name instanceof Node\Identifier ? $base->name->toString() : '';
        array_unshift($calls, ['method' => $baseMethod, 'args' => $base->args, 'node' => $base]);

        $this->processChain($calls, $ctx, $expr);
    }

    /** @return Node|null the base call (StaticCall) at the root of a fluent chain */
    private function collectChain(Node $node, array &$calls): ?Node
    {
        if ($node instanceof Expr\MethodCall) {
            $base = $this->collectChain($node->var, $calls);
            $method = $node->name instanceof Node\Identifier ? $node->name->toString() : null;
            if ($method !== null) {
                $calls[] = ['method' => $method, 'args' => $node->args, 'node' => $node];
            }
            return $base;
        }
        if ($node instanceof Expr\StaticCall) {
            return $node;
        }
        return null;
    }

    private function processChain(array $calls, array $ctx, Node $wholeExpr): void
    {
        $verb = null;
        $methodsList = [];
        $path = null;
        $handlerNode = null;
        $middleware = $ctx['middleware'];
        $prefix = $ctx['prefix'];
        $name = $ctx['name'];
        $domain = $ctx['domain'];
        $controller = $ctx['controller'];
        $namespace = $ctx['namespace'];
        $actionHandler = null;
        $wheres = [];
        $groupClosure = null;

        foreach ($calls as $c) {
            $m = $c['method'];
            $args = $c['args'];
            if (in_array($m, self::VERBS, true)) {
                $verb = $m;
                $methodsList = $m === 'any' ? ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'] : [strtoupper($m)];
                $path = Util::literalString($args[0]->value ?? null) ?? '?dynamic';
                $handlerNode = $args[1]->value ?? null;
            } elseif ($m === 'match') {
                $verb = 'match';
                $methodsList = array_map('strtoupper', Util::stringArray($args[0]->value ?? null));
                $path = Util::literalString($args[1]->value ?? null) ?? '?dynamic';
                $handlerNode = $args[2]->value ?? null;
            } elseif (in_array($m, ['resource', 'apiResource', 'singleton'], true)) {
                $verb = $m;
                $methodsList = ['ANY'];
                $path = Util::literalString($args[0]->value ?? null) ?? '?dynamic';
                $handlerNode = $args[1]->value ?? null;
            } elseif ($m === 'view') {
                $verb = 'view';
                $methodsList = ['GET'];
                $path = Util::literalString($args[0]->value ?? null) ?? '?dynamic';
                $handlerNode = $args[1]->value ?? null;
            } elseif ($m === 'redirect') {
                $verb = 'redirect';
                $methodsList = ['GET'];
                $path = Util::literalString($args[0]->value ?? null) ?? '?dynamic';
                $handlerNode = $args[1]->value ?? null;
            } elseif ($m === 'fallback') {
                $verb = 'fallback';
                $methodsList = ['ANY'];
                $path = '{fallback}';
                $handlerNode = $args[0]->value ?? null;
            } elseif ($m === 'middleware') {
                $middleware = array_merge($middleware, Util::stringArray($args[0]->value ?? null));
            } elseif ($m === 'name') {
                $name .= Util::literalString($args[0]->value ?? null) ?? '';
            } elseif ($m === 'prefix') {
                $prefix = self::joinPrefix($prefix, Util::literalString($args[0]->value ?? null) ?? '');
            } elseif ($m === 'namespace') {
                $namespace = self::joinNamespace($namespace, Util::literalString($args[0]->value ?? null));
            } elseif ($m === 'domain') {
                $domain = Util::literalString($args[0]->value ?? null);
            } elseif ($m === 'controller') {
                $controller = Util::literalString($args[0]->value ?? null);
            } elseif ($m === 'where') {
                if (count($args) >= 2) {
                    $wheres[Util::literalString($args[0]->value ?? null) ?? '?'] = Util::literalString($args[1]->value ?? null);
                } elseif (isset($args[0]) && $args[0]->value instanceof Expr\Array_) {
                    foreach ($args[0]->value->items as $item) {
                        if ($item === null) continue;
                        $k = Util::literalString($item->key);
                        if ($k !== null) $wheres[$k] = Util::literalString($item->value);
                    }
                }
            } elseif ($m === 'group') {
                $groupClosure = $args[0]->value ?? null;
                if ($groupClosure instanceof Expr\Array_) {
                    // Route::group(['prefix' => .., 'middleware' => .., 'namespace' => ..], function () {...}):
                    // the array holds the group's attributes and the routes are in the second argument.
                    $attrs = self::keyedItems($groupClosure);
                    if (isset($attrs['prefix'])) {
                        $prefix = self::joinPrefix($prefix, Util::literalString($attrs['prefix']) ?? '');
                    }
                    if (isset($attrs['middleware'])) {
                        $middleware = array_merge($middleware, Util::stringArray($attrs['middleware']));
                    }
                    if (isset($attrs['namespace'])) {
                        $namespace = self::joinNamespace($namespace, Util::literalString($attrs['namespace']));
                    }
                    if (isset($attrs['as'])) {
                        $name .= Util::literalString($attrs['as']) ?? '';
                    }
                    if (isset($attrs['domain'])) {
                        $domain = Util::literalString($attrs['domain']);
                    }
                    $groupClosure = $args[1]->value ?? null;
                }
            }
        }

        // Route::get('/x', ['uses' => 'C@m', 'middleware' => .., 'as' => ..]): the second argument is an
        // action array, not a [Class::class, 'method'] pair.
        if ($verb !== null && $handlerNode instanceof Expr\Array_) {
            $action = self::keyedItems($handlerNode);
            if ($action !== []) {
                if (isset($action['middleware'])) {
                    $middleware = array_merge($middleware, Util::stringArray($action['middleware']));
                }
                if (isset($action['as'])) {
                    $name .= Util::literalString($action['as']) ?? '';
                }
                $actionHandler = $action['uses'] ?? null;
                if ($actionHandler === null) {
                    // ['middleware' => .., function () {...}] keeps its closure as the one unkeyed item.
                    foreach ($handlerNode->items as $item) {
                        if ($item !== null && $item->key === null) {
                            $actionHandler = $item->value;
                            break;
                        }
                    }
                }
                $handlerNode = $actionHandler;
            }
        }

        $newCtx = [
            'prefix' => $prefix, 'middleware' => $middleware, 'name' => $name, 'domain' => $domain,
            'controller' => $controller, 'namespace' => $namespace,
        ];

        if ($groupClosure !== null) {
            if ($groupClosure instanceof Expr\Closure || $groupClosure instanceof Expr\ArrowFunction) {
                $body = $groupClosure instanceof Expr\Closure ? $groupClosure->stmts : [new Stmt\Return_($groupClosure->expr)];
                $this->walkStmts($body, $newCtx);
            }
            return;
        }

        if ($verb === null) {
            return; // not a leaf route registration (e.g. bare Route::middleware(...) with no group/verb yet)
        }

        $effectivePath = '/' . trim(rtrim($prefix, '/') . '/' . ltrim($path ?? '', '/'), '/');
        if ($effectivePath === '') $effectivePath = '/';
        $handlerRaw = $this->describeHandler($handlerNode, $controller, $verb);
        $params = [];
        if (preg_match_all('/\{(\w+)(\??)\}/', $effectivePath, $m2)) {
            $params = $m2[1];
        }

        [$line, ] = [$wholeExpr->getStartLine(), null];
        Util::emit($this->out, [
            't' => 'route',
            'file' => $this->relPath,
            'line' => $line,
            'methods' => $methodsList,
            'path' => $effectivePath,
            'name' => $name ?: null,
            'handler_raw' => $handlerRaw,
            'middleware' => array_values(array_unique($middleware)),
            'params' => $params,
            'domain' => $domain,
            'group_prefix' => $prefix ?: null,
            'namespace' => $namespace !== '' ? $namespace : null,
            'wheres' => $wheres,
            'verb_kind' => $verb,
        ]);
    }

    private static function joinPrefix(string $prefix, string $seg): string
    {
        return $prefix ? rtrim($prefix, '/') . '/' . ltrim($seg, '/') : $seg;
    }

    /**
     * Laravel's own rule for nested group namespaces: a leading backslash replaces the outer
     * namespace, anything else is appended to it. A namespace that is not a literal string leaves
     * the outer one as it was.
     */
    private static function joinNamespace(string $outer, ?string $inner): string
    {
        if ($inner === null || $inner === '') {
            return $outer;
        }
        if ($outer === '' || str_starts_with($inner, '\\')) {
            return trim($inner, '\\');
        }
        return trim($outer, '\\') . '\\' . trim($inner, '\\');
    }

    /** @return array<string, Node> the string-keyed items of an array literal, by key */
    private static function keyedItems(Expr\Array_ $array): array
    {
        $out = [];
        foreach ($array->items as $item) {
            if ($item === null || $item->key === null) {
                continue;
            }
            $key = Util::literalString($item->key);
            if ($key !== null) {
                $out[$key] = $item->value;
            }
        }
        return $out;
    }

    private function describeHandler($node, ?string $controller, string $verb): string
    {
        if ($node === null) {
            return $controller ? $controller . '@?' : '?';
        }
        if ($node instanceof Expr\Array_) {
            $items = $node->items;
            $cls = isset($items[0]) ? (Util::literalString($items[0]->value) ?? '?') : '?';
            $method = isset($items[1]) ? (Util::literalString($items[1]->value) ?? '?') : '?';
            return $cls . '::' . $method;
        }
        if ($node instanceof Node\Scalar\String_) {
            $val = $node->value;
            if ($controller && !str_contains($val, '@') && !str_contains($val, '::')) {
                return $controller . '@' . $val;
            }
            return $val;
        }
        if ($node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
            return 'closure@' . $node->getStartLine();
        }
        return Util::literalString($node) ?? '?dynamic';
    }
}
