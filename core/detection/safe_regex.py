"""
core/detection/safe_regex.py
Regular expressions that cannot freeze a scan.

Python's own matcher goes back and tries again when a match fails, so a pattern
like ``(a+)+$`` can need years on a short text (ReDoS).  Mail text is written by
attackers, so the user's patterns are run here in another way: the pattern
becomes a set of states and the text is read once, from left to right.  The time
grows only with the length of the text, whatever the pattern is.

Supported: literals, ``.``, ``[...]``, ``\\d \\w \\s`` (and capitals), ``|``, groups,
``* + ? {m,n}``, ``^ $ \\b \\B``.  Not supported (and refused with a message):
look-ahead / look-behind and back-references.  Capital and small letters are the
same; ``^`` and ``$`` work on every line.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from re import _constants as _c  # type: ignore[attr-defined]
from re import _parser  # type: ignore[attr-defined]
from typing import Any

MAX_PATTERN_CHARS = 300
MAX_STATES = 3000
_CACHE_LIMIT = 4000          # remembered steps; emptied when full, so memory stays small


class PatternError(ValueError):
    """The pattern cannot be used; the text says why in plain words."""


def _is_word(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


_CATEGORIES: dict[Any, Callable[[str], bool]] = {
    _c.CATEGORY_DIGIT: str.isdecimal,
    _c.CATEGORY_NOT_DIGIT: lambda ch: not ch.isdecimal(),
    _c.CATEGORY_SPACE: str.isspace,
    _c.CATEGORY_NOT_SPACE: lambda ch: not ch.isspace(),
    _c.CATEGORY_WORD: _is_word,
    _c.CATEGORY_NOT_WORD: lambda ch: not _is_word(ch),
}

_EDGE = ""                   # "character" before the start and after the end of the text


def _variants(ch: str) -> tuple[str, ...]:
    """The character in both cases (only one-letter forms)."""
    return tuple({c for c in (ch, ch.lower(), ch.upper()) if len(c) == 1})


class SafeRegex:
    """A compiled pattern; :meth:`search` says if it occurs anywhere in a text."""

    def __init__(self, pattern: str) -> None:
        if not pattern:
            raise PatternError("The pattern is empty.")
        if len(pattern) > MAX_PATTERN_CHARS:
            raise PatternError(f"The pattern is too long (at most {MAX_PATTERN_CHARS} characters).")
        try:
            tree = _parser.parse(pattern)
        except (re.error, OverflowError, RecursionError) as exc:
            raise PatternError(f"This is not a valid regular expression: {exc}.") from exc
        if tree.state.flags & ~re.UNICODE:
            raise PatternError("Flags such as (?s) are not supported. Capital and small letters are always the same.")
        self.pattern = pattern
        # ("char", test, next) | ("jump", next, ...) | ("at", kind, next) | ("match",)
        self._states: list[tuple[Any, ...]] = []
        end = self._add(("match",))
        try:
            self._start = self._build(tree, end)
        except RecursionError as exc:
            raise PatternError("The pattern has too many levels of brackets.") from exc
        self._steps: dict[tuple[frozenset[int], str, str], tuple[frozenset[int], bool]] = {}
        if self.search(""):
            raise PatternError("This pattern matches an empty text, so it would match every mail.")

    # ---------------------------------------------------------------- building
    def _add(self, state: tuple[Any, ...]) -> int:
        if len(self._states) >= MAX_STATES:
            raise PatternError("The pattern is too large: use smaller numbers in {m,n}.")
        self._states.append(state)
        return len(self._states) - 1

    def _build(self, items: Iterable[Any], following: int) -> int:
        """States for a sequence, built from the back; returns its first state."""
        for op, arg in reversed(list(items)):
            following = self._item(op, arg, following)
        return following

    def _item(self, op: Any, arg: Any, following: int) -> int:
        if op is _c.LITERAL:
            wanted = _variants(chr(arg))
            return self._add(("char", lambda ch: ch in wanted, following))
        if op is _c.NOT_LITERAL:
            refused = _variants(chr(arg))
            return self._add(("char", lambda ch: ch not in refused, following))
        if op is _c.ANY:
            return self._add(("char", lambda ch: ch != "\n", following))
        if op is _c.IN:
            return self._add(("char", self._char_set(arg), following))
        if op is _c.BRANCH:
            return self._add(("jump", *[self._build(branch, following) for branch in arg[1]]))
        if op is _c.SUBPATTERN:
            if arg[1] or arg[2]:
                raise PatternError("Flags inside the pattern are not supported.")
            return self._build(arg[3], following)
        if op in (_c.MAX_REPEAT, _c.MIN_REPEAT):
            least, most, inner = arg
            return self._repeat(least, most, inner, following)
        if op is _c.AT:
            if arg not in (_c.AT_BEGINNING, _c.AT_BEGINNING_STRING, _c.AT_END, _c.AT_END_STRING,
                           _c.AT_BOUNDARY, _c.AT_NON_BOUNDARY):
                raise PatternError("This position mark is not supported.")
            return self._add(("at", arg, following))
        if op in (_c.ASSERT, _c.ASSERT_NOT):
            raise PatternError("Look-ahead and look-behind, (?=...) or (?<=...), are not supported.")
        if op in (_c.GROUPREF, _c.GROUPREF_EXISTS):
            raise PatternError("Back-references such as \\1 are not supported.")
        raise PatternError("The pattern uses something that is not supported.")

    def _repeat(self, least: int, most: Any, items: Any, following: int) -> int:
        if most is _c.MAXREPEAT:
            loop = self._add(("jump", following))
            self._states[loop] = ("jump", self._build(items, loop), following)
            following = loop
        else:
            end = following
            for _ in range(most - least):
                following = self._add(("jump", self._build(items, following), end))
        for _ in range(least):
            following = self._build(items, following)
        return following

    @staticmethod
    def _char_set(items: Iterable[Any]) -> Callable[[str], bool]:
        negate = False
        tests: list[Callable[[str], bool]] = []
        for op, arg in items:
            if op is _c.NEGATE:
                negate = True
            elif op is _c.LITERAL:
                tests.append(lambda ch, c=chr(arg): ch == c)  # type: ignore[misc]
            elif op is _c.RANGE:
                tests.append(lambda ch, low=chr(arg[0]), high=chr(arg[1]): low <= ch <= high)  # type: ignore[misc]
            elif op is _c.CATEGORY:
                tests.append(_CATEGORIES[arg])
            else:
                raise PatternError("The pattern uses a character set that is not supported.")

        def test(ch: str) -> bool:
            return any(t(form) for form in _variants(ch) for t in tests) is not negate

        return test

    # ---------------------------------------------------------------- matching
    @staticmethod
    def _holds(kind: Any, before: str, after: str) -> bool:
        if kind is _c.AT_BEGINNING:
            return before in (_EDGE, "\n")
        if kind is _c.AT_BEGINNING_STRING:
            return before == _EDGE
        if kind is _c.AT_END:
            return after in (_EDGE, "\n")
        if kind is _c.AT_END_STRING:
            return after == _EDGE
        boundary = (before != _EDGE and _is_word(before)) != (after != _EDGE and _is_word(after))
        return boundary if kind is _c.AT_BOUNDARY else not boundary

    def _step(self, active: frozenset[int], before: str, ch: str) -> tuple[frozenset[int], bool]:
        """Follow all free moves, then read *ch*; ``(next states, matched before ch)``."""
        key = (active, before, ch)
        known = self._steps.get(key)
        if known is not None:
            return known
        todo, matched = [self._start, *active], False
        seen: set[int] = set()
        following: set[int] = set()
        while todo:
            number = todo.pop()
            if number in seen:
                continue
            seen.add(number)
            state = self._states[number]
            if state[0] == "char":
                if ch != _EDGE and state[1](ch):
                    following.add(state[2])
            elif state[0] == "jump":
                todo.extend(state[1:])
            elif state[0] == "at":
                if self._holds(state[1], before, ch):
                    todo.append(state[2])
            else:
                matched = True
        if len(self._steps) >= _CACHE_LIMIT:
            self._steps.clear()
        result = (frozenset(following), matched)
        self._steps[key] = result
        return result

    def search(self, text: str) -> bool:
        active: frozenset[int] = frozenset()
        before = _EDGE
        for ch in text:
            active, matched = self._step(active, before, ch)
            if matched:
                return True
            before = ch
        return self._step(active, before, _EDGE)[1]
