"""Detector base class and registry.

A detector inspects one file's content and yields Findings. New detectors
register themselves with @register so the scanner picks them up without any
central list to keep in sync.
"""

from __future__ import annotations

import abc
import re
from collections.abc import Iterable, Iterator
from typing import Type

from ..findings import Finding

_REGISTRY: list[Type[Detector]] = []


def register(cls: Type[Detector]) -> Type[Detector]:
    """Class decorator. Adds a detector to the global registry."""
    _REGISTRY.append(cls)
    return cls


def all_detectors() -> list[Detector]:
    """Instantiate every registered detector."""
    return [cls() for cls in _REGISTRY]


def source_lines(content: str) -> list[str]:
    """The lines of a file as its language and a code host count them: only a
    line feed ends a line (the scanner has already read \\r\\n and \\r as one).

    str.splitlines() also cuts at a form feed, a vertical tab, U+001C to
    U+001E, U+0085, U+2028 and U+2029. Python, for one, reads all of those as
    part of the line, so one such character moved every later line number and
    cut a statement in two for the rules that read line by line.
    """
    return content.split("\n")


_JS_FILE = (".js", ".jsx", ".ts", ".tsx")
_JS_LINE_END = re.compile("[\u2028\u2029]")


def numbered_lines(file_path: str, content: str) -> Iterator[tuple[int, str]]:
    """(line number, text) for the rules that read a file line by line.

    In JavaScript and TypeScript, U+2028 and U+2029 end a line as well (a
    `//` comment stops there), so a line holding one is given in parts, each
    with the number of the line it sits on.
    """
    js = file_path.lower().endswith(_JS_FILE)
    for number, line in enumerate(source_lines(content), start=1):
        if js and _JS_LINE_END.search(line):
            for part in _JS_LINE_END.split(line):
                yield number, part
        else:
            yield number, line


class Detector(abc.ABC):
    """Base class for all detectors.

    Subclasses set `name` and `category` and implement `scan_file`.
    """

    name: str = "unnamed"
    category: str = "uncategorized"

    @abc.abstractmethod
    def scan_file(self, file_path: str, content: str) -> Iterable[Finding]:
        """Yield Findings for a single file. Must not raise on bad input."""
        raise NotImplementedError
