<?php

namespace Sastrike\PhpIndex;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeVisitorAbstract;

/**
 * Emits {"t":"symbol"|"ref"|"taint"} JSON lines for one file's AST.
 * The whole AST is already built (php-parser parses eagerly), so class-like nodes are handled
 * fully at enterNode() time — no leave-time deferral needed.
 */
final class Indexer extends NodeVisitorAbstract
{
    private string $namespace = '';
    /** @var string[] */
    private array $classStack = [];
    /** @var string[] */
    private array $funcStack = [];
    /** @var array<int,int> line-start byte offsets */
    private array $lineOffsets = [];

    public function __construct(
        private readonly mixed $out,
        private readonly string $relPath,
        private readonly string $src,
        private readonly PatternMatcher $patterns,
    ) {
        $this->lineOffsets = Util::lineOffsets($src);
    }

    public function enterNode(Node $node)
    {
        if ($node instanceof Stmt\Namespace_) {
            $this->namespace = $node->name?->toString() ?? '';
            $this->emitSymbol('namespace', $this->namespace ?: '\\', $this->namespace, $node, null, null, [], []);
            return null;
        }

        if ($node instanceof Stmt\Class_ || $node instanceof Stmt\Interface_ || $node instanceof Stmt\Trait_ || $node instanceof Stmt\Enum_) {
            $this->handleClassLike($node);
            return null;
        }

        if ($node instanceof Stmt\Function_) {
            $qn = $this->nsJoin($node->name->toString());
            $this->emitSymbol('function', $node->name->toString(), $qn, $node, null, $this->paramsSignature($node->params), [
                'params' => $this->paramsAttrs($node->params),
            ], $this->funcModifiers($node));
            $this->funcStack[] = $qn;
            return null;
        }

        if ($node instanceof Stmt\ClassMethod) {
            $classQn = end($this->classStack) ?: null;
            $qn = $classQn ? $classQn . '::' . $node->name->toString() : $node->name->toString();
            $this->funcStack[] = $qn;
            return null;
        }

        if ($node instanceof Stmt\Use_ || $node instanceof Stmt\GroupUse) {
            $this->handleUse($node);
            return null;
        }

        $this->handleExprRefsAndTaint($node);
        return null;
    }

    public function leaveNode(Node $node)
    {
        if ($node instanceof Stmt\Class_ || $node instanceof Stmt\Interface_ || $node instanceof Stmt\Trait_ || $node instanceof Stmt\Enum_) {
            array_pop($this->classStack);
        } elseif ($node instanceof Stmt\Function_ || $node instanceof Stmt\ClassMethod) {
            array_pop($this->funcStack);
        }
        return null;
    }

    // ---------------------------------------------------------------- class-like

    private function handleClassLike(Node $node): void
    {
        $shortName = $node->name?->toString() ?? ('anonymous@' . $node->getStartLine());
        $qn = $this->nsJoin($shortName);
        $kind = match (true) {
            $node instanceof Stmt\Interface_ => 'interface',
            $node instanceof Stmt\Trait_ => 'trait',
            default => 'class',
        };

        $extends = [];
        $implements = [];
        if ($node instanceof Stmt\Class_) {
            if ($node->extends !== null) {
                $extends[] = $this->resolvedName($node->extends);
            }
            foreach ($node->implements as $i) {
                $implements[] = $this->resolvedName($i);
            }
        } elseif ($node instanceof Stmt\Interface_) {
            foreach ($node->extends as $e) {
                $extends[] = $this->resolvedName($e);
            }
        }

        $traits = [];
        foreach ($node->stmts as $stmt) {
            if ($stmt instanceof Stmt\TraitUse) {
                foreach ($stmt->traits as $t) {
                    $traits[] = $this->resolvedName($t);
                }
            }
        }

        $baseShort = $extends ? PatternMatcher::shortName($extends[0]) : null;
        $implShort = array_map([PatternMatcher::class, 'shortName'], $implements);
        $traitShort = array_map([PatternMatcher::class, 'shortName'], $traits);

        $isModel = in_array($baseShort, ['Model', 'Authenticatable', 'Pivot'], true);
        $isController = str_ends_with($shortName, 'Controller') || $baseShort === 'Controller';
        $isFormRequest = $baseShort === 'FormRequest';
        $isCommand = $baseShort === 'Command';
        $isPolicy = str_ends_with($shortName, 'Policy');
        $isJob = in_array('ShouldQueue', $implShort, true) || in_array('Queueable', $traitShort, true);
        $isListener = str_ends_with($shortName, 'Listener') || str_contains($this->relPath, '/Listeners/');
        $isMiddleware = $this->hasMiddlewareHandle($node);

        $attrs = [
            'extends' => $extends[0] ?? null,
            'implements' => $implements,
            'traits' => $traits,
            'is_form_request' => $isFormRequest,
            'is_model' => $isModel,
            'is_controller' => $isController,
            'is_middleware' => $isMiddleware,
            'is_job' => $isJob,
            'is_listener' => $isListener,
            'is_command' => $isCommand,
            'is_policy' => $isPolicy,
        ];

        if ($isModel) {
            $attrs = array_merge($attrs, $this->modelAttrs($node));
        }
        if ($isFormRequest) {
            $attrs['rules'] = $this->formRequestRules($node);
        }

        $symbolKind = match (true) {
            $isFormRequest => 'form_request',
            $isModel => 'model',
            $isController => 'controller',
            $isMiddleware => 'middleware',
            $isJob => 'job',
            $isListener => 'listener',
            $isCommand => 'command',
            $isPolicy => 'policy',
            default => $kind,
        };

        $modifiers = [];
        if ($node instanceof Stmt\Class_) {
            if ($node->isAbstract()) $modifiers[] = 'abstract';
            if ($node->isFinal()) $modifiers[] = 'final';
            if ($node->isReadonly()) $modifiers[] = 'readonly';
        }

        $this->emitSymbol($symbolKind, $shortName, $qn, $node, null, null, $attrs, $modifiers);

        foreach ($extends as $e) {
            $this->emitRef('extends', end($this->funcStack) ?: null, $e, $node);
        }
        foreach ($implements as $i) {
            $this->emitRef('implements', end($this->funcStack) ?: null, $i, $node);
        }
        foreach ($traits as $t) {
            $this->emitRef('uses_trait', end($this->funcStack) ?: null, $t, $node);
        }

        $this->classStack[] = $qn;
        $this->emitMembers($node, $qn);
    }

    private function hasMiddlewareHandle(Node $node): bool
    {
        foreach ($node->stmts as $stmt) {
            if ($stmt instanceof Stmt\ClassMethod && $stmt->name->toString() === 'handle' && count($stmt->params) >= 2) {
                $p0 = $stmt->params[0]->type ? Util::nameOf($stmt->params[0]->type) : '';
                $p1 = $stmt->params[1]->type ? Util::nameOf($stmt->params[1]->type) : '';
                if (str_contains((string) $p0, 'Request') && str_contains((string) $p1, 'Closure')) {
                    return true;
                }
            }
        }
        return false;
    }

    private function modelAttrs(Node $node): array
    {
        $fillable = $guarded = [];
        $casts = [];
        $table = null;
        $relations = [];
        foreach ($node->stmts as $stmt) {
            if ($stmt instanceof Stmt\Property) {
                $pname = $stmt->props[0]->name->toString();
                $default = $stmt->props[0]->default ?? null;
                if ($pname === 'fillable') {
                    $fillable = Util::stringArray($default);
                } elseif ($pname === 'guarded') {
                    $guarded = Util::stringArray($default);
                } elseif ($pname === 'table') {
                    $table = Util::literalString($default);
                } elseif ($pname === 'casts' && $default instanceof Expr\Array_) {
                    foreach ($default->items as $item) {
                        if ($item === null) continue;
                        $key = Util::literalString($item->key);
                        $val = Util::literalString($item->value);
                        if ($key !== null) {
                            $casts[$key] = $val ?? '';
                        }
                    }
                }
            } elseif ($stmt instanceof Stmt\ClassMethod && $stmt->isPublic() && !$stmt->isStatic()) {
                if ($this->methodReturnsRelation($stmt)) {
                    $relations[] = $stmt->name->toString();
                }
            }
        }
        return compact('fillable', 'guarded', 'casts', 'table', 'relations');
    }

    private function methodReturnsRelation(Stmt\ClassMethod $m): bool
    {
        static $relMethods = ['hasMany', 'belongsTo', 'hasOne', 'belongsToMany', 'morphMany', 'morphOne',
            'morphTo', 'morphToMany', 'hasManyThrough', 'hasOneThrough'];
        if ($m->stmts === null) {
            return false;
        }
        $found = false;
        $walker = function (Node $n) use (&$walker, &$found, $relMethods) {
            if ($found) return;
            if ($n instanceof Expr\MethodCall && $n->name instanceof Node\Identifier && in_array($n->name->toString(), $relMethods, true)) {
                $found = true;
                return;
            }
            foreach ($n->getSubNodeNames() as $prop) {
                $child = $n->$prop ?? null;
                if ($child instanceof Node) {
                    $walker($child);
                } elseif (is_array($child)) {
                    foreach ($child as $c) {
                        if ($c instanceof Node) $walker($c);
                    }
                }
            }
        };
        foreach ($m->stmts as $s) {
            $walker($s);
        }
        return $found;
    }

    private function formRequestRules(Node $node): array
    {
        foreach ($node->stmts as $stmt) {
            if ($stmt instanceof Stmt\ClassMethod && $stmt->name->toString() === 'rules' && $stmt->stmts !== null) {
                foreach ($stmt->stmts as $s) {
                    if ($s instanceof Stmt\Return_ && $s->expr instanceof Expr\Array_) {
                        $rules = [];
                        foreach ($s->expr->items as $item) {
                            if ($item === null) continue;
                            $key = Util::literalString($item->key);
                            if ($key === null) continue;
                            if ($item->value instanceof Expr\Array_) {
                                $parts = Util::stringArray($item->value);
                                $rules[$key] = implode('|', $parts);
                            } else {
                                $rules[$key] = Util::literalString($item->value) ?? '';
                            }
                        }
                        return $rules;
                    }
                }
            }
        }
        return [];
    }

    private function emitMembers(Node $node, string $classQn): void
    {
        foreach ($node->stmts as $stmt) {
            if ($stmt instanceof Stmt\ClassMethod) {
                $mqn = $classQn . '::' . $stmt->name->toString();
                $mods = $this->funcModifiers($stmt);
                $this->emitSymbol('method', $stmt->name->toString(), $mqn, $stmt, $classQn, $this->paramsSignature($stmt->params), [
                    'params' => $this->paramsAttrs($stmt->params),
                ], $mods);
            } elseif ($stmt instanceof Stmt\Property) {
                foreach ($stmt->props as $p) {
                    $pqn = $classQn . '::$' . $p->name->toString();
                    $this->emitSymbol('property', $p->name->toString(), $pqn, $stmt, $classQn, null, [], $this->propModifiers($stmt));
                }
            } elseif ($stmt instanceof Stmt\ClassConst) {
                foreach ($stmt->consts as $c) {
                    $cqn = $classQn . '::' . $c->name->toString();
                    $this->emitSymbol('constant', $c->name->toString(), $cqn, $stmt, $classQn, null, [], []);
                }
            }
        }
    }

    // ---------------------------------------------------------------- refs & taint on expressions

    private function handleExprRefsAndTaint(Node $node): void
    {
        $fromQn = end($this->funcStack) ?: null;

        if ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name) {
            $fname = $this->resolvedName($node->name);
            $short = PatternMatcher::shortName($fname);
            $this->emitRef('call', $fromQn, $short, $node, $node->args);
            if (in_array($short, ['view', 'App\\view'], true) || $short === 'view') {
                $this->emitRef('renders_view', $fromQn, Util::literalString($node->args[0]->value ?? null) ?? '', $node, $node->args);
            }
            foreach ($this->patterns->matchCall($short) as $p) {
                $this->emitTaint($p, $node, $fromQn);
            }
        } elseif ($node instanceof Expr\StaticCall && $node->class instanceof Node\Name && $node->name instanceof Node\Identifier) {
            $class = $this->resolvedName($node->class);
            $method = $node->name->toString();
            $short = PatternMatcher::shortName($class);
            $this->emitRef('static_access', $fromQn, $short . '::' . $method, $node, $node->args, ['resolved_class' => $class]);
            if ($method === 'dispatch' || str_ends_with($short, 'Job')) {
                $this->emitRef('dispatches', $fromQn, $class, $node, $node->args);
            }
            foreach ($this->patterns->matchStaticCall($short, $method) as $p) {
                $this->emitTaint($p, $node, $fromQn);
            }
            // Eloquent's static proxy calls (Model::whereRaw(...), Model::create(...), Model::where(...))
            // are `Expr\StaticCall` nodes syntactically, but the pattern table treats them as instance
            // method calls ("method_call" patterns) — match those too so e.g. Post::whereRaw() is caught.
            foreach ($this->patterns->matchMethodCall($method) as $p) {
                $this->emitTaint($p, $node, $fromQn);
            }
        } elseif ($node instanceof Expr\MethodCall && $node->name instanceof Node\Identifier) {
            $method = $node->name->toString();
            $target = $this->receiverHint($node->var) . '->' . $method;
            $this->emitRef('call', $fromQn, $target, $node, $node->args);
            if ($method === 'view') {
                $this->emitRef('renders_view', $fromQn, Util::literalString($node->args[0]->value ?? null) ?? '', $node, $node->args);
            }
            if (in_array($method, ['dispatch', 'dispatchNow'], true)) {
                $this->emitRef('dispatches', $fromQn, $this->receiverHint($node->var), $node, $node->args);
            }
            foreach ($this->patterns->matchMethodCall($method) as $p) {
                $this->emitTaint($p, $node, $fromQn);
            }
        } elseif ($node instanceof Expr\New_ && $node->class instanceof Node\Name) {
            $class = $this->resolvedName($node->class);
            $this->emitRef('new', $fromQn, $class, $node, $node->args);
        } elseif ($node instanceof Expr\Variable && is_string($node->name)) {
            $sg = strtoupper($node->name);
            if (in_array($sg, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES', '_SERVER'], true)) {
                foreach ($this->patterns->matchSuperglobal($sg) as $p) {
                    $this->emitTaint($p, $node, $fromQn);
                }
            }
        }
    }

    private function receiverHint(Node $var): string
    {
        if ($var instanceof Expr\Variable && $var->name === 'this') {
            return end($this->classStack) ?: '$this';
        }
        if ($var instanceof Expr\Variable && is_string($var->name)) {
            return '$' . $var->name;
        }
        if ($var instanceof Expr\StaticCall || $var instanceof Expr\MethodCall) {
            return '(chain)';
        }
        return '?';
    }

    private function handleUse(Node $node): void
    {
        $fromQn = end($this->funcStack) ?: null;
        if ($node instanceof Stmt\Use_) {
            foreach ($node->uses as $u) {
                $this->emitRef('import', $fromQn, $u->name->toString(), $node);
            }
        } elseif ($node instanceof Stmt\GroupUse) {
            $prefix = $node->prefix->toString();
            foreach ($node->uses as $u) {
                $this->emitRef('import', $fromQn, $prefix . '\\' . $u->name->toString(), $node);
            }
        }
    }

    // ---------------------------------------------------------------- emit helpers

    private function emitSymbol(string $kind, string $name, string $qn, Node $node, ?string $parentQn, ?string $signature, array $attrs, array $modifiers): void
    {
        Util::emit($this->out, [
            't' => 'symbol',
            'kind' => $kind,
            'name' => $name,
            'qualified_name' => $qn,
            'file' => $this->relPath,
            'start_line' => $node->getStartLine(),
            'end_line' => $node->getEndLine(),
            'parent_qn' => $parentQn,
            'signature' => $signature,
            'modifiers' => $modifiers,
            'attrs' => $attrs,
        ]);
    }

    private function emitRef(string $kind, ?string $fromQn, string $targetName, Node $node, array $args = [], array $extraAttrs = []): void
    {
        [$line, $col] = $this->pos($node);
        $record = [
            't' => 'ref',
            'kind' => $kind,
            'from_qn' => $fromQn,
            'target_name' => $targetName,
            'file' => $this->relPath,
            'line' => $line,
            'col' => $col,
            'args_summary' => $args ? Util::argsSummary($args, $this->src) : null,
            'attrs' => $extraAttrs,
        ];
        // args_summary is the first argument only. The rest is kept apart, and only where there is
        // one, e.g. the ['except' => [...]] of $this->middleware('auth', ['except' => [...]]).
        if (count($args) > 1) {
            $record['args_rest'] = Util::argsRest($args, $this->src);
        }
        Util::emit($this->out, $record);
    }

    private function emitTaint(array $pattern, Node $node, ?string $fromQn): void
    {
        [$line, $col] = $this->pos($node);
        Util::emit($this->out, [
            't' => 'taint',
            'role' => $pattern['role'],
            'sub_kind' => $pattern['sub_kind'],
            'file' => $this->relPath,
            'line' => $line,
            'col' => $col,
            'snippet' => Util::snippetOf($node, $this->src),
            'pattern_id' => $pattern['id'],
            'confidence' => $pattern['confidence'],
            'symbol_qn' => $fromQn,
            'attrs' => [
                'category' => $pattern['category'] ?? null,
                'cwe' => $pattern['cwe'] ?? null,
            ],
        ]);
    }

    private function pos(Node $node): array
    {
        $line = $node->getStartLine();
        $col = Util::columnFor($this->lineOffsets, $line, $node->getStartFilePos());
        return [$line, $col];
    }

    private function resolvedName(Node\Name $name): string
    {
        $resolved = $name->getAttribute('resolvedName');
        if ($resolved instanceof Node\Name) {
            return $resolved->toString();
        }
        return $name->toString();
    }

    private function nsJoin(string $short): string
    {
        return $this->namespace ? $this->namespace . '\\' . $short : $short;
    }

    private function paramsSignature(array $params): string
    {
        $parts = [];
        foreach ($params as $p) {
            $t = $p->type ? Util::nameOf($p->type) . ' ' : '';
            $name = is_string($p->var->name ?? null) ? $p->var->name : '?';
            $parts[] = trim($t) . ' $' . $name;
        }
        return '(' . implode(', ', $parts) . ')';
    }

    private function paramsAttrs(array $params): array
    {
        $out = [];
        foreach ($params as $p) {
            $out[] = [
                'name' => is_string($p->var->name ?? null) ? $p->var->name : null,
                'type' => $p->type ? Util::nameOf($p->type) : null,
            ];
        }
        return $out;
    }

    private function funcModifiers(Node $node): array
    {
        $mods = [];
        if (method_exists($node, 'isStatic') && $node->isStatic()) $mods[] = 'static';
        if (method_exists($node, 'isPublic') && $node->isPublic()) $mods[] = 'public';
        if (method_exists($node, 'isProtected') && $node->isProtected()) $mods[] = 'protected';
        if (method_exists($node, 'isPrivate') && $node->isPrivate()) $mods[] = 'private';
        if (method_exists($node, 'isAbstract') && $node->isAbstract()) $mods[] = 'abstract';
        if (method_exists($node, 'isFinal') && $node->isFinal()) $mods[] = 'final';
        if (method_exists($node, 'byRef') && $node->byRef) $mods[] = 'by_ref';
        return $mods;
    }

    private function propModifiers(Stmt\Property $node): array
    {
        $mods = [];
        if ($node->isStatic()) $mods[] = 'static';
        if ($node->isPublic()) $mods[] = 'public';
        if ($node->isProtected()) $mods[] = 'protected';
        if ($node->isPrivate()) $mods[] = 'private';
        if ($node->isReadonly()) $mods[] = 'readonly';
        return $mods;
    }
}
