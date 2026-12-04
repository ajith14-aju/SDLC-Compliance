"""Syntax-aware minimal source slicing for approved Model B requests. @req REQ-012"""

from __future__ import annotations

from collections.abc import Callable
from importlib import import_module
from pathlib import PurePosixPath
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field


class SourceSlice(BaseModel):
    """Tree-sitter selected syntax node and its source coordinates."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    path: str = Field(min_length=1, max_length=1000)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    text: str


class SliceError(ValueError):
    """Raised when a safe syntax slice cannot be produced."""


class Parser(Protocol):
    """Minimal tree-sitter parser contract."""

    def parse(self, source: bytes) -> object:
        """Parse one source buffer."""


class _ParserAdapter:
    """Validate the dynamic parser object at the optional dependency boundary."""

    def __init__(self, parser: object) -> None:
        self._parser = parser

    def parse(self, source: bytes) -> object:
        parse_operation = getattr(self._parser, "parse", None)
        if not callable(parse_operation):
            raise SliceError("tree-sitter parser has no parse operation")
        tree: object = parse_operation(source)
        return tree


class TreeSitterSliceExtractor:
    """Select the smallest named syntax node covering an explicit line range."""

    _LANGUAGES = {
        ".c": "c",
        ".cc": "cpp",
        ".cpp": "cpp",
        ".cs": "c_sharp",
        ".go": "go",
        ".java": "java",
        ".js": "javascript",
        ".jsx": "javascript",
        ".py": "python",
        ".rb": "ruby",
        ".rs": "rust",
        ".ts": "typescript",
        ".tsx": "tsx",
    }

    def __init__(
        self,
        parser_factory: Callable[[str], Parser] | None = None,
    ) -> None:
        self._parser_factory = parser_factory or self._load_parser

    def extract(
        self,
        path: str,
        source: str,
        *,
        start_line: int,
        end_line: int,
        max_bytes: int = 16_384,
    ) -> SourceSlice:
        """Extract a complete smallest syntax node; never fall back to whole-file text."""
        if start_line < 1 or end_line < start_line or max_bytes < 1:
            raise ValueError("invalid source slice range or size limit")
        suffix = PurePosixPath(path.replace("\\", "/")).suffix.casefold()
        language = self._LANGUAGES.get(suffix)
        if language is None:
            raise SliceError("tree-sitter language is not configured for this file")
        source_bytes = source.encode("utf-8")
        offsets = [0]
        offsets.extend(index + 1 for index, value in enumerate(source_bytes) if value == 10)
        if end_line > len(offsets):
            raise SliceError("requested source line is outside the file")
        range_start = offsets[start_line - 1]
        range_end = offsets[end_line] if end_line < len(offsets) else len(source_bytes)
        if range_end <= range_start:
            raise SliceError("requested source range is empty")
        try:
            tree = self._parser_factory(language).parse(source_bytes)
        except (ImportError, OSError, RuntimeError, ValueError) as error:
            raise SliceError("tree-sitter parser is unavailable for this language") from error
        root = getattr(tree, "root_node", None)
        if root is None or bool(getattr(root, "has_error", True)):
            raise SliceError("tree-sitter could not parse the requested source")

        selected = root
        while True:
            children = getattr(selected, "children", ())
            candidate = next(
                (
                    child
                    for child in children
                    if bool(getattr(child, "is_named", True))
                    and getattr(child, "start_byte", -1) <= range_start
                    and getattr(child, "end_byte", -1) >= range_end
                ),
                None,
            )
            if candidate is None:
                break
            selected = candidate
        selected_start = getattr(selected, "start_byte", -1)
        selected_end = getattr(selected, "end_byte", -1)
        if not isinstance(selected_start, int) or not isinstance(selected_end, int):
            raise SliceError("tree-sitter returned invalid source coordinates")
        selected_bytes = source_bytes[selected_start:selected_end]
        if not selected_bytes or len(selected_bytes) > max_bytes:
            raise SliceError("smallest syntax node exceeds the configured snippet limit")
        point = getattr(selected, "start_point", (start_line - 1, 0))
        end_point = getattr(selected, "end_point", (end_line - 1, 0))
        return SourceSlice(
            path=path,
            start_line=int(point[0]) + 1,
            end_line=int(end_point[0]) + 1,
            text=selected_bytes.decode("utf-8"),
        )

    @staticmethod
    def _load_parser(language: str) -> Parser:
        """Load the optional pinned tree-sitter language pack at runtime."""
        try:
            module = import_module("tree_sitter_language_pack")
            get_parser = getattr(module, "get_parser", None)
            if not callable(get_parser):
                raise SliceError("tree-sitter language pack has no parser factory")
            parser: object = get_parser(language)
        except (ImportError, AttributeError, OSError, RuntimeError, TypeError, ValueError) as error:
            raise SliceError("tree-sitter language pack is unavailable") from error
        return _ParserAdapter(parser)
