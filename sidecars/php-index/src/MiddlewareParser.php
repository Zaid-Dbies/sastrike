<?php

namespace Sastrike\PhpIndex;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;

/**
 * Extracts middleware alias/global registrations from bootstrap/app.php (Laravel 11+,
 * ->withMiddleware(function (Middleware $middleware) {...})) and app/Http/Kernel.php
 * (Laravel <=10, $middleware / $middlewareGroups / $middlewareAliases|$routeMiddleware).
 * Emits {"t":"middleware"} lines.
 */
final class MiddlewareParser
{
    public function __construct(private readonly mixed $out, private readonly string $relPath)
    {
    }

    public function walk(array $stmts): void
    {
        $isBootstrapApp = str_ends_with($this->relPath, 'bootstrap/app.php');
        $isKernel = str_ends_with($this->relPath, 'Http/Kernel.php');
        if (!$isBootstrapApp && !$isKernel) {
            return;
        }

        $visitor = new class($this, $isBootstrapApp, $isKernel) extends NodeVisitorAbstract {
            public function __construct(
                private readonly MiddlewareParser $owner,
                private readonly bool $isBootstrapApp,
                private readonly bool $isKernel,
            ) {
            }

            public function enterNode(Node $node)
            {
                if ($this->isBootstrapApp && $node instanceof Expr\MethodCall
                    && $node->name instanceof Node\Identifier && $node->name->toString() === 'withMiddleware') {
                    $closureArg = $node->args[0]->value ?? null;
                    if ($closureArg instanceof Expr\Closure) {
                        $paramName = null;
                        if (isset($closureArg->params[0]) && is_string($closureArg->params[0]->var->name ?? null)) {
                            $paramName = $closureArg->params[0]->var->name;
                        }
                        $this->owner->walkWithMiddlewareBody($closureArg->stmts, $paramName ?? 'middleware');
                    }
                }
                if ($this->isKernel && $node instanceof Stmt\Property) {
                    $pname = $node->props[0]->name->toString();
                    $default = $node->props[0]->default ?? null;
                    if ($pname === 'middleware') {
                        $this->owner->emitList(Util::stringArray($default), true);
                    } elseif ($pname === 'middlewareAliases' || $pname === 'routeMiddleware') {
                        $this->owner->emitAssoc($default);
                    } elseif ($pname === 'middlewareGroups') {
                        $this->owner->emitGroups($default);
                    }
                }
                return null;
            }
        };

        $traverser = new NodeTraverser();
        $traverser->addVisitor($visitor);
        $traverser->traverse($stmts);
    }

    public function walkWithMiddlewareBody(?array $stmts, string $paramName): void
    {
        if ($stmts === null) {
            return;
        }
        foreach ($stmts as $stmt) {
            if (!($stmt instanceof Stmt\Expression) || !($stmt->expr instanceof Expr\MethodCall)) {
                continue;
            }
            // Real Laravel apps chain these, e.g. `$middleware->alias([...])->priority([...]);` —
            // `alias()` is not a top-level statement, it's the receiver of the outer `priority()`
            // call. Walk the whole chain down to the $middleware variable and process every call
            // in it, the same way RouteParser::collectChain handles Route::... fluent chains.
            $calls = [];
            $base = $this->collectMiddlewareChain($stmt->expr, $paramName, $calls);
            if (!$base) {
                continue;
            }
            foreach ($calls as $call) {
                $this->applyMiddlewareCall($call['method'], $call['args']);
            }
        }
    }

    /** @return bool true if the chain bottoms out at the $paramName variable */
    private function collectMiddlewareChain(Node $node, string $paramName, array &$calls): bool
    {
        if ($node instanceof Expr\MethodCall) {
            $base = $this->collectMiddlewareChain($node->var, $paramName, $calls);
            $method = $node->name instanceof Node\Identifier ? $node->name->toString() : null;
            if ($method !== null) {
                $calls[] = ['method' => $method, 'args' => $node->args];
            }
            return $base;
        }
        return $node instanceof Expr\Variable && $node->name === $paramName;
    }

    private function applyMiddlewareCall(string $method, array $args): void
    {
        if ($method === 'alias') {
            $this->emitAssoc($args[0]->value ?? null);
        } elseif (in_array($method, ['append', 'prepend', 'use'], true)) {
            $this->emitList(Util::stringArray($args[0]->value ?? null), true);
        } elseif ($method === 'group') {
            $name = Util::literalString($args[0]->value ?? null) ?? '?';
            foreach (Util::stringArray($args[1]->value ?? null) as $cls) {
                $this->emitOne($name . ':' . PatternMatcher::shortName($cls), $cls, false);
            }
        }
        // 'priority' (an ordering hint, no new alias/class info) and other calls are ignored.
    }

    public function emitAssoc(?Node $arrayNode): void
    {
        if (!($arrayNode instanceof Expr\Array_)) {
            return;
        }
        foreach ($arrayNode->items as $item) {
            if ($item === null) continue;
            $alias = Util::literalString($item->key);
            $class = Util::literalString($item->value);
            if ($alias !== null && $class !== null) {
                $this->emitOne($alias, $class, false);
            }
        }
    }

    public function emitGroups(?Node $arrayNode): void
    {
        if (!($arrayNode instanceof Expr\Array_)) {
            return;
        }
        foreach ($arrayNode->items as $item) {
            if ($item === null) continue;
            $groupName = Util::literalString($item->key) ?? '?';
            foreach (Util::stringArray($item->value) as $cls) {
                $this->emitOne($groupName . ':' . PatternMatcher::shortName($cls), $cls, false);
            }
        }
    }

    public function emitList(array $classes, bool $global): void
    {
        foreach ($classes as $cls) {
            $this->emitOne(PatternMatcher::shortName($cls), $cls, $global);
        }
    }

    private function emitOne(string $alias, string $class, bool $global): void
    {
        Util::emit($this->out, [
            't' => 'middleware',
            'alias' => $alias,
            'class' => $class,
            'global' => $global,
            'category' => $this->categorize($alias, $class),
            'file' => $this->relPath,
        ]);
    }

    private function categorize(string $alias, string $class): string
    {
        $s = strtolower($alias . ' ' . $class);
        return match (true) {
            str_contains($s, 'csrf') => 'csrf',
            str_contains($s, 'throttle') || str_contains($s, 'ratelimit') => 'throttle',
            str_contains($s, 'cors') => 'cors',
            str_contains($s, 'sanctum') || str_contains($s, 'auth') || str_contains($s, 'verified') || str_contains($s, 'signed') => 'auth',
            str_contains($s, 'can:') || str_contains($s, 'authorize') || str_contains($s, 'polic') || str_contains($s, 'gate') => 'authorization',
            str_contains($s, 'trim') || str_contains($s, 'sanitize') || str_contains($s, 'strip') || str_contains($s, 'convertempty') => 'input-sanitizer',
            default => 'other',
        };
    }
}
