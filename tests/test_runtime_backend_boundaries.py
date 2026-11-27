"""Runtime packages must not import or reference compile-time text-model transports.

Checked structurally via AST, not by grepping class-name strings: aliased
imports (``from ... import OllamaBackend as OB``), wildcard imports, the
package re-export path (``from msx_agent.judgment import ...``), and
module-qualified references (``backends.OllamaBackend``) are all rejected.
``JudgmentError`` remains importable — it is a plain exception type, not a
transport.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

RUNTIME_PACKAGES = ("playbooks", "chassis", "monitor", "fleet", "watchdog")
# Text transports, plus ``backend_from_name`` — the factory that constructs
# them — so a runtime selector cannot call the transports without naming them.
FORBIDDEN_NAMES = frozenset(
    {"OllamaBackend", "AnthropicBackend", "backend_from_name", "compiler_backend_from_name"}
)
# The backends module and the judgment package (which re-exports the
# transports in ``__all__``) are the only import surfaces to police.
FORBIDDEN_MODULES = frozenset({"msx_agent.judgment.backends", "msx_agent.judgment"})


def _module_parts(path: Path, package_root: Path) -> tuple[str, ...]:
    rel = path.relative_to(package_root).with_suffix("")
    parts = rel.parts
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ("msx_agent",) + parts


def _import_target(node: ast.ImportFrom, module_parts: tuple[str, ...]) -> str | None:
    """Resolve an ImportFrom to its absolute dotted module name."""
    if node.level == 0:
        return node.module
    base = module_parts[: len(module_parts) - node.level]
    if node.module:
        return ".".join((*base, *node.module.split(".")))
    return ".".join(base) if base else None


def _dotted_chain(node: ast.Attribute) -> str | None:
    """Flatten ``a.b.c`` attribute access to a dotted name, else None."""
    parts: list[str] = []
    value: ast.AST = node
    while isinstance(value, ast.Attribute):
        parts.append(value.attr)
        value = value.value
    if isinstance(value, ast.Name):
        parts.append(value.id)
        return ".".join(reversed(parts))
    return None


def _track_module_bindings(tree: ast.Module, module_parts: tuple[str, ...]) -> dict[str, str]:
    """Map local names bound to the judgment package or backends module."""
    bindings: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in FORBIDDEN_MODULES:
                    bindings[alias.asname or alias.name.split(".")[-1]] = alias.name
        elif isinstance(node, ast.ImportFrom):
            target = _import_target(node, module_parts)
            if target in FORBIDDEN_MODULES:
                for alias in node.names:
                    if alias.name == "backends":
                        bindings[alias.asname or "backends"] = "msx_agent.judgment.backends"
    return bindings


def _offenders(module_path: Path, package_root: Path) -> Iterator[str]:
    tree = ast.parse(module_path.read_text(), filename=str(module_path))
    rel = module_path.relative_to(package_root)
    module_parts = _module_parts(module_path, package_root)
    bindings = _track_module_bindings(tree, module_parts)

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            target = _import_target(node, module_parts)
            if target not in FORBIDDEN_MODULES:
                continue
            for alias in node.names:
                if alias.name == "*":
                    yield f"{rel}: wildcard import from {target}"
                elif alias.name in FORBIDDEN_NAMES:
                    yield f"{rel}: imports {target}.{alias.name}"
        elif isinstance(node, ast.Attribute):
            chain = _dotted_chain(node)
            if chain is None:
                continue
            head, _, rest = chain.partition(".")
            base = bindings.get(head)
            full = f"{base}.{rest}" if base else chain
            prefix, _, last = full.rpartition(".")
            if rest and last in FORBIDDEN_NAMES and prefix in FORBIDDEN_MODULES:
                yield f"{rel}: references {full}"


def test_runtime_packages_do_not_import_or_reference_text_backends() -> None:
    package_root = Path(__file__).parents[1] / "src" / "msx_agent"
    offenders: list[str] = []
    for package in RUNTIME_PACKAGES:
        for module in sorted((package_root / package).rglob("*.py")):
            offenders.extend(_offenders(module, package_root))
    assert offenders == []
