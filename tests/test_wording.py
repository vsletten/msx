"""What msx says to people counts its nouns: "1 device", "2 devices", never "device(s)"."""

import ast
import re
from pathlib import Path

from msx_agent.wording import plural

SOURCE = Path(__file__).parent.parent / "src" / "msx_agent"

# An interpolation that is a count: len(...), a name that says so, or a number formatted with
# thousands separators.
COUNT = re.compile(
    r"(^|_)(count|days|hours|rows|pages|attempts?|missed|staged|found|needed|members|targets"
    r"|remaining|reboot|total)$|Count$|Machines$"
)
# The words after it: a noun ending in "s", perhaps after one adjective ("exposed devices").
PLURAL = re.compile(r" ([A-Za-z-]+ )?([A-Za-z-]+s)\b")
NOT_NOUNS = {"is", "was", "has", "does", "its", "this", "as", "plus", "minus"}


def _a_count(value: ast.FormattedValue) -> bool:
    expr = value.value
    if isinstance(expr, ast.Call):
        return isinstance(expr.func, ast.Name) and expr.func.id == "len"
    if value.format_spec is not None and "," in ast.unparse(value.format_spec):
        return True
    name = (
        expr.attr
        if isinstance(expr, ast.Attribute)
        else expr.id
        if isinstance(expr, ast.Name)
        else None
    )
    return bool(name and COUNT.search(name))


def counted_plurals(source: str) -> list[str]:
    """Each count in ``source``'s f-strings followed by a fixed plural ("{days} days"), which
    reads "1 days" when the count is one. Python joins adjacent f-string fragments before this
    sees them, so a count and its noun on two lines are one string here."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.JoinedStr):
            continue
        for value, after in zip(node.values, node.values[1:], strict=False):
            if not (isinstance(value, ast.FormattedValue) and isinstance(after, ast.Constant)):
                continue
            words = PLURAL.match(str(after.value))
            if _a_count(value) and words and words.group(2) not in NOT_NOUNS:
                found.append(f"{value.lineno}: {{{ast.unparse(value.value)}}}{words.group(0)}")
    return found


def test_plural_names_one_in_the_singular_and_any_other_count_in_the_plural() -> None:
    assert plural(1, "device") == "1 device"
    assert plural(0, "device") == "0 devices"
    assert plural(2, "failed sign-in") == "2 failed sign-ins"
    assert plural(3, "person", "people") == "3 people"
    assert plural(10_000, "row") == "10,000 rows"


def test_no_message_counts_a_noun_as_one_or_more() -> None:
    hedged = [
        f"{path.relative_to(SOURCE)}:{number}"
        for path in sorted(SOURCE.rglob("*.py"))
        if path.name != "wording.py"
        for number, line in enumerate(path.read_text().splitlines(), 1)
        if "(s)" in line
    ]
    assert hedged == []


def test_no_message_puts_a_fixed_plural_after_a_count() -> None:
    fixed = [
        f"{path.relative_to(SOURCE)}:{line}"
        for path in sorted(SOURCE.rglob("*.py"))
        for line in counted_plurals(path.read_text())
    ]
    assert fixed == []


def test_the_fixed_plural_check_finds_a_count_split_across_lines() -> None:
    source = (
        'note = (\n    f"read {len(rows)} "\n    "rows in {attempts} "\n    f"{days} days"\n)\n'
    )
    assert counted_plurals(source) == ["2: {len(rows)} rows", "4: {days} days"]
    assert counted_plurals("f\"{plural(days, 'day')} left, {name} settings\"") == []
