"""Counted nouns in what msx says to people: "1 device", "2 devices", never "device(s)"."""


def plural(count: int, word: str, words: str | None = None) -> str:
    """``count``, with thousands separated, and ``word``, or ``words`` (``word`` and an
    "s" unless given) when it isn't one."""
    return f"{count:,} {word if count == 1 else words or f'{word}s'}"
