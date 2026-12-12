"""Per-language structural tables the walker in adapter.py drives off of.

Rather than compiled tree-sitter `Query` S-expressions (which need per-grammar field-name knowledge
that varies subtly release to release), the walker uses `child_by_field_name` on the node types listed
here plus a grammar-uniform trick: for any call-like node the text between the node's start and its
`arguments` field's start is the callee expression exactly as written (e.g. ``DB::select``,
``$request->input``, ``os.system``, ``child_process.exec``) — this is what gets matched against
patterns.py. This table says *which* node types each language uses for each concept.
"""

from __future__ import annotations

from dataclasses import dataclass, field

GRAMMAR_BY_LANG = {
    "php": "php",
    "python": "python",
    "javascript": "javascript",
    "jsx": "javascript",
    "typescript": "typescript",
    "tsx": "tsx",
}


@dataclass(frozen=True)
class NodeTypes:
    namespace: set[str] = field(default_factory=set)
    class_like: set[str] = field(default_factory=set)  # class/interface/trait/component
    function_like: set[str] = field(default_factory=set)  # top-level or nested function
    method_like: set[str] = field(default_factory=set)  # inside a class body
    property_like: set[str] = field(default_factory=set)
    const_like: set[str] = field(default_factory=set)
    call_like: set[str] = field(default_factory=set)  # has an 'arguments' field
    new_like: set[str] = field(default_factory=set)
    import_like: set[str] = field(default_factory=set)
    extends_containers: set[str] = field(default_factory=set)  # nodes that mark inheritance
    implements_containers: set[str] = field(default_factory=set)
    use_trait: set[str] = field(default_factory=set)
    echo_like: set[str] = field(default_factory=set)
    variable_like: set[str] = field(default_factory=set)  # plain identifier/variable read
    jsx_attribute: set[str] = field(default_factory=set)
    member_access: set[str] = field(default_factory=set)  # non-call member/property access


PHP = NodeTypes(
    namespace={"namespace_definition"},
    class_like={"class_declaration", "interface_declaration", "trait_declaration"},
    function_like={"function_definition"},
    method_like={"method_declaration"},
    property_like={"property_declaration"},
    const_like={"const_declaration"},
    call_like={"function_call_expression", "member_call_expression", "scoped_call_expression",
               "nullsafe_member_call_expression"},
    new_like={"object_creation_expression"},
    import_like={"namespace_use_declaration"},
    extends_containers={"base_clause"},
    implements_containers={"class_interface_clause"},
    use_trait={"use_declaration"},
    echo_like={"echo_statement", "print_intrinsic"},
    variable_like={"variable_name"},
)

PYTHON = NodeTypes(
    class_like={"class_definition"},
    function_like={"function_definition"},
    call_like={"call"},
    import_like={"import_statement", "import_from_statement"},
)

JS = NodeTypes(
    class_like={"class_declaration"},
    function_like={"function_declaration", "arrow_function", "function_expression"},
    method_like={"method_definition"},
    call_like={"call_expression"},
    new_like={"new_expression"},
    import_like={"import_statement"},
    extends_containers={"class_heritage"},
    jsx_attribute={"jsx_attribute"},
    member_access={"member_expression"},
)

CONFIG_BY_GRAMMAR: dict[str, NodeTypes] = {
    "php": PHP,
    "python": PYTHON,
    "javascript": JS,
    "typescript": JS,
    "tsx": JS,
}
