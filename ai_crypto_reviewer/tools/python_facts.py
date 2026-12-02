"""Bounded Python binding and value analysis for defensive static checks."""

from __future__ import annotations

import ast
from collections import Counter
from dataclasses import dataclass, replace

BUILTINS = {name: f"builtins.{name}" for name in ("eval", "exec", "__import__", "input")}
MAX_TRACKED_SOURCES = 12


@dataclass(frozen=True, order=True)
class Source:
    name: str
    line: int


@dataclass(frozen=True)
class Fact:
    qualified: str | None = None
    constant: bool = False
    value: str | bytes | int | bool | None = None
    sources: tuple[Source, ...] = ()
    uncertain: bool = True
    steps: tuple[Source, ...] = ()
    deferred_binding: bool = False

    @property
    def status(self) -> str:
        if self.constant:
            return "constant"
        if self.sources:
            return "possible_input" if self.uncertain else "input"
        return "unknown"


UNKNOWN = Fact()


def merge(left: Fact, right: Fact) -> Fact:
    if left == right:
        return left
    qualified = left.qualified if left.qualified == right.qualified else None
    same_constant = (left.constant and right.constant
                     and type(left.value) is type(right.value) and left.value == right.value)
    uncertain_binding = left.qualified != right.qualified or left.deferred_binding or right.deferred_binding
    return Fact(qualified, same_constant, left.value if same_constant else None,
                join_sources(left, right), steps=join_steps(left, right),
                deferred_binding=uncertain_binding)


def join_sources(*facts: Fact) -> tuple[Source, ...]:
    return tuple(sorted({source for fact in facts for source in fact.sources}))[:MAX_TRACKED_SOURCES]


def join_steps(*facts: Fact) -> tuple[Source, ...]:
    return tuple(sorted({step for fact in facts for step in fact.steps},
                        key=lambda step: (step.line, step.name)))[:MAX_TRACKED_SOURCES]


def join_environments(left: dict[str, Fact], right: dict[str, Fact]) -> dict[str, Fact]:
    return {key: merge(left.get(key, UNKNOWN), right.get(key, UNKNOWN))
            for key in left.keys() | right.keys()}


class Bindings(ast.NodeVisitor):
    """Collect names local to a block without descending into child scopes."""

    def __init__(self, statements: list[ast.stmt]):
        self.counts: Counter[str] = Counter()
        self.last_lines: dict[str, int] = {}
        self.external: set[str] = set()
        for statement in statements:
            self.visit(statement)

    def mark(self, name: str, line: int) -> None:
        self.counts[name] += 1
        self.last_lines[name] = max(line, self.last_lines.get(name, 0))

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.mark(node.id, node.lineno)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.mark(alias.asname or alias.name.split(".")[0], node.lineno)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name != "*":
                self.mark(alias.asname or alias.name, node.lineno)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.mark(node.name, node.lineno)

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Lambda(self, node: ast.Lambda) -> None:
        pass

    def visit_ListComp(self, node: ast.ListComp) -> None:
        for child in ast.walk(node):
            if isinstance(child, ast.NamedExpr):
                self.visit(child.target)

    visit_SetComp = visit_ListComp
    visit_DictComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp

    def visit_Global(self, node: ast.Global) -> None:
        self.external.update(node.names)

    visit_Nonlocal = visit_Global

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.mark(node.name, node.lineno)
        self.generic_visit(node)

    def visit_MatchAs(self, node: ast.MatchAs) -> None:
        if node.name:
            self.mark(node.name, node.lineno)
        self.generic_visit(node)

    def visit_MatchStar(self, node: ast.MatchStar) -> None:
        if node.name:
            self.mark(node.name, node.lineno)

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        if node.rest:
            self.mark(node.rest, node.lineno)
        self.generic_visit(node)


def parameter_names(args: ast.arguments) -> set[str]:
    parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]
    return {arg.arg for arg in parameters if arg is not None}


class PythonFacts:
    """Walk source syntax with lexical bindings and bounded intraprocedural joins."""

    def __init__(self, tree: ast.Module, on_call, *, flow: bool, configured_sources: set[str]):
        self.on_call = on_call
        self.flow = flow
        self.source_names = {"builtins.input"} | configured_sources
        self.diagnostics: list[dict] = []
        bindings = Bindings(tree.body)
        env = {name: Fact(qualified=qualified) for name, qualified in BUILTINS.items()}
        self.walk_block(tree.body, env, "<module>", bindings)

    def diagnose(self, node: ast.AST, message: str) -> None:
        diagnostic = {"line": node.lineno, "reason": message, "kind": "analysis_limit"}
        if diagnostic not in self.diagnostics:
            self.diagnostics.append(diagnostic)

    def walk_block(self, statements, env, scope, bindings, class_parent=None):
        for statement in statements:
            self.statement(statement, env, scope, bindings, class_parent)

    def statement(self, node, env, scope, bindings, class_parent):
        def read(expr):
            return self.expression(expr, env, scope, node)

        def block(statements, variables):
            self.walk_block(statements, variables, scope, bindings, class_parent)

        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                env[name] = Fact(qualified=alias.name if alias.asname else name)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    self.diagnose(node, "Wildcard import may change local bindings.")
                    env.update({name: UNKNOWN for name in env})
                else:
                    qualified = f"{node.module}.{alias.name}" if node.module and not node.level else None
                    env[alias.asname or alias.name] = Fact(qualified=qualified)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for expression in node.decorator_list:
                read(expression)
            is_class = isinstance(node, ast.ClassDef)
            if is_class:
                for expression in [*node.bases, *(keyword.value for keyword in node.keywords)]:
                    read(expression)
                parameters = set()
            else:
                for expression in [*node.args.defaults, *node.args.kw_defaults]:
                    read(expression)
                parameters = parameter_names(node.args)

            env[node.name] = UNKNOWN
            child_bindings = Bindings(node.body)
            inherited = class_parent if class_parent is not None else env
            deferred = {name: Fact(qualified=value.qualified, deferred_binding=value.deferred_binding)
                        for name, value in inherited.items()}
            if class_parent is None:
                # Functions can run after later writes in their enclosing scope.
                for name, count in bindings.counts.items():
                    if count > 1 or bindings.last_lines[name] > node.lineno:
                        deferred[name] = Fact(deferred_binding=True)
            child_env = inherited.copy() if is_class else deferred.copy()
            local_names = parameters | child_bindings.external
            if not is_class:
                local_names |= child_bindings.counts.keys()
            child_env.update({name: UNKNOWN for name in local_names})
            nested_scope = node.name if scope == "<module>" else f"{scope}.{node.name}"
            self.walk_block(node.body, child_env, nested_scope, child_bindings,
                            deferred if is_class else None)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            if isinstance(node, ast.AnnAssign) and node.value is None:
                return
            value = read(node.value)
            if isinstance(node, ast.AugAssign):
                original = read(node.target)
                value = Fact(sources=join_sources(original, value), steps=join_steps(original, value))
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                self.bind(target, value, env)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                self.bind(target, UNKNOWN, env)
        elif isinstance(node, ast.If):
            read(node.test)
            left, right = env.copy(), env.copy()
            block(node.body, left)
            block(node.orelse, right)
            env.update(join_environments(left, right))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            if not isinstance(node, ast.While):
                read(node.iter)
            loop_bindings = Bindings(node.body)
            head = env.copy()
            # The body can be skipped or repeated. Widen names that may be reassigned.
            for name in loop_bindings.counts:
                incoming = head.get(name, UNKNOWN)
                head[name] = Fact(sources=incoming.sources, steps=incoming.steps, deferred_binding=True)
            if isinstance(node, ast.While):
                self.expression(node.test, head, scope, node)
            if isinstance(node, (ast.For, ast.AsyncFor)):
                self.bind(node.target, UNKNOWN, head)
            block(node.body, head)
            after = join_environments(env, head)
            otherwise = after.copy()
            block(node.orelse, otherwise)
            env.update(join_environments(after, otherwise))
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            self.diagnose(node, "Global and nonlocal writes are outside local data flow.")
        elif isinstance(node, (ast.Try, ast.Match, ast.With, ast.AsyncWith)) or type(node).__name__ == "TryStar":
            self.diagnose(node, f"{type(node).__name__} control flow is outside the supported model.")
            affected = Bindings([node])
            scoped = env.copy()
            scoped.update({name: UNKNOWN for name in affected.counts})
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.stmt):
                    block([child], scoped.copy())
                elif isinstance(child, ast.expr):
                    self.expression(child, scoped, scope, node)
                else:
                    for statement in getattr(child, "body", []):
                        block([statement], scoped.copy())
            env.update({name: UNKNOWN for name in affected.counts})
        else:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    read(child)

    def expression(self, node, env, scope, statement) -> Fact:
        if node is None:
            return UNKNOWN

        def read(expr):
            return self.expression(expr, env, scope, statement)

        if isinstance(node, ast.Name):
            fact = env.get(node.id, UNKNOWN)
            if fact.deferred_binding:
                self.diagnose(node, f"Binding for {node.id} depends on execution order or control flow.")
            return fact
        if isinstance(node, ast.Attribute):
            base = read(node.value)
            return Fact(qualified=f"{base.qualified}.{node.attr}") if base.qualified else UNKNOWN
        if isinstance(node, ast.Constant):
            if type(node.value) in (str, bytes, bool, int, type(None)):
                return Fact(constant=True, value=node.value, uncertain=False)
            return UNKNOWN
        if isinstance(node, ast.Call):
            target = read(node.func)
            arguments = [read(item) for item in node.args]
            keywords = {item.arg: read(item.value) for item in node.keywords}
            self.on_call(node, scope, statement, target, arguments, keywords)
            if target.qualified in self.source_names:
                return Fact(sources=(Source(target.qualified, node.lineno),), uncertain=False)
            inputs = (*arguments, *keywords.values())
            return Fact(sources=join_sources(*inputs), steps=join_steps(*inputs))
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = read(node.left), read(node.right)
            if (self.flow and left.constant and right.constant
                    and isinstance(left.value, (str, bytes)) and type(left.value) is type(right.value)
                    and len(left.value) + len(right.value) <= 4096):
                return Fact(constant=True, value=left.value + right.value, uncertain=False)
            return Fact(sources=join_sources(left, right),
                        uncertain=(left.uncertain or right.uncertain
                                   or not (left.sources or right.sources)),
                        steps=join_steps(left, right))
        if isinstance(node, ast.NamedExpr):
            value = read(node.value)
            self.bind(node.target, value, env)
            return value
        if isinstance(node, ast.IfExp):
            read(node.test)
            left, right = env.copy(), env.copy()
            first = self.expression(node.body, left, scope, statement)
            second = self.expression(node.orelse, right, scope, statement)
            env.update(join_environments(left, right))
            return merge(first, second)
        if isinstance(node, ast.BoolOp):
            value = read(node.values[0])
            for operand in node.values[1:]:
                optional_env = env.copy()
                alternative = self.expression(operand, optional_env, scope, statement)
                env.update(join_environments(env, optional_env))
                value = merge(value, alternative)
            return value
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.Lambda)):
            self.diagnose(node, f"{type(node).__name__} expression scope is outside the supported model.")
            if not isinstance(node, ast.Lambda):
                for child in ast.walk(node):
                    if isinstance(child, ast.NamedExpr):
                        self.bind(child.target, UNKNOWN, env)
            return UNKNOWN
        collected = [read(child) for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
        return Fact(sources=join_sources(*collected), steps=join_steps(*collected)) if collected else UNKNOWN

    def bind(self, target, value: Fact, env: dict[str, Fact]) -> None:
        if isinstance(target, ast.Name):
            if value.sources:
                assigned = Fact(steps=(Source(target.id, target.lineno),))
                value = replace(value, steps=join_steps(value, assigned))
            env[target.id] = value if self.flow else Fact(qualified=value.qualified)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.bind(item, UNKNOWN, env)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, UNKNOWN, env)
