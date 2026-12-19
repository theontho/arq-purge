"""Arq-style POSIX component exclusion matcher and logical path model."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, TypeAlias
from unicodedata import normalize

from .errors import ArqRuleError
from .model import PathParts
from .storage import open_regular_file

_MAX_RULES_BYTES = 4 * 1024 * 1024

RuleKind: TypeAlias = Literal["basename", "relative_suffix", "absolute", "recursive"]


def parse_posix_parts(path: str, *, require_absolute: bool = False) -> PathParts:
    """Parse a POSIX path into validated components without empty or traversal segments."""
    if not path:
        raise ArqRuleError("Empty path is not allowed")
    if "\x00" in path:
        raise ArqRuleError("NUL byte in path is not allowed")
    if "\\" in path:
        raise ArqRuleError("Backslash in path is not allowed")
    if require_absolute and not path.startswith("/"):
        raise ArqRuleError("Expected an absolute POSIX path")
    if path == "/":
        return ()
    trimmed = path[1:] if path.startswith("/") else path
    parts = tuple(trimmed.split("/"))
    for part in parts:
        if part in ("", ".", ".."):
            raise ArqRuleError("Malformed path component")
    return parts


@dataclass(frozen=True, slots=True)
class LogicalPath:
    """Logical filesystem path independent of backup storage layout or host OS."""

    folder_base: PathParts
    relative: PathParts
    ambiguous: bool = False

    @property
    def absolute(self) -> PathParts:
        return self.folder_base + self.relative

    def child(self, name: str, *, ambiguous: bool = False) -> LogicalPath:
        if not name or "\x00" in name or "/" in name or name in (".", ".."):
            raise ArqRuleError("Invalid logical path child component")
        return LogicalPath(
            folder_base=self.folder_base,
            relative=(*self.relative, name),
            ambiguous=self.ambiguous or ambiguous,
        )

    @classmethod
    def from_local_path(cls, local_path: str, relative: PathParts = ()) -> LogicalPath:
        return cls(
            folder_base=parse_posix_parts(local_path, require_absolute=True),
            relative=relative,
        )


class PathIds:
    """Intern raw components, retaining the boundary between folder and relative paths."""

    def __init__(self) -> None:
        self._ids: dict[tuple[int, str], int] = {}

    def intern(self, path: LogicalPath) -> int:
        parent = 0
        for name in (*path.folder_base, "", *path.relative):
            parent = self._ids.setdefault((parent, name), len(self._ids) + 1)
        # A retained subtree may have a colliding sibling in only some snapshots.
        return -parent if path.ambiguous else parent


@dataclass(frozen=True, slots=True)
class CompiledRule:
    raw_pattern: str
    kind: RuleKind
    components: tuple[str, ...]
    dir_only: bool = False

    @property
    def is_anchored(self) -> bool:
        return self.raw_pattern.startswith("/")


def _validate_text(text: str) -> None:
    if "\ufeff" in text:
        raise ArqRuleError("BOM (U+FEFF) is not allowed in rules or overrides")
    if re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", text):
        raise ArqRuleError("Control or line separator in rule pattern")


def _compile_rule(pattern: str) -> CompiledRule:
    if not pattern or not pattern.strip():
        raise ArqRuleError("Empty rule pattern is not allowed")
    if "\x00" in pattern:
        raise ArqRuleError("NUL byte in rule pattern is not allowed")
    if "\n" in pattern or "\r" in pattern:
        raise ArqRuleError("Newline in rule pattern is not allowed")
    _validate_text(pattern)
    if pattern != pattern.strip():
        raise ArqRuleError("Leading or trailing whitespace in rule pattern")
    if "[" in pattern:
        raise ArqRuleError("Bracket expressions are not supported")
    if "\\" in pattern:
        raise ArqRuleError("Backslash in rule pattern is not allowed")
    if pattern.startswith("!"):
        raise ArqRuleError("Negation rules are not supported")
    if pattern == "/":
        raise ArqRuleError("Root-only pattern '/' is not allowed")

    anchored = pattern.startswith("/")
    # A single trailing slash restricts the rule to directories, so a pattern such as
    # "wt-*/" can never remove an ordinary file like "wt-2023-taxes.pdf".
    dir_only = len(pattern) > 1 and pattern.endswith("/") and not pattern.endswith("//")
    body = pattern[:-1] if dir_only else pattern
    trimmed = body[1:] if anchored else body
    components = tuple(normalize("NFC", trimmed).split("/"))
    for component in components:
        if component in ("", ".", ".."):
            raise ArqRuleError("Malformed rule component")

    kind: RuleKind
    if "**" in components:
        kind = "recursive"
    elif anchored:
        kind = "absolute"
    elif len(components) == 1:
        kind = "basename"
    else:
        kind = "relative_suffix"

    return CompiledRule(raw_pattern=pattern, kind=kind, components=components, dir_only=dir_only)


def component_key(name: str, *, case_sensitive: bool) -> str:
    name = normalize("NFC", name)
    if case_sensitive:
        return name
    return name.replace("\u0131", "i").replace("\u0130", "i").casefold()


def same_components(left: PathParts, right: PathParts, *, case_sensitive: bool) -> bool:
    return len(left) == len(right) and all(
        component_key(a, case_sensitive=case_sensitive)
        == component_key(b, case_sensitive=case_sensitive)
        for a, b in zip(left, right, strict=True)
    )


def _match_component(name: str, pattern: str, *, case_sensitive: bool) -> bool:
    return fnmatch.fnmatchcase(
        component_key(name, case_sensitive=case_sensitive),
        component_key(pattern, case_sensitive=case_sensitive),
    )


def _match_exact_components(
    target: PathParts, pattern: tuple[str, ...], *, case_sensitive: bool
) -> bool:
    if len(target) != len(pattern):
        return False
    return all(
        _match_component(comp, pat, case_sensitive=case_sensitive)
        for comp, pat in zip(target, pattern, strict=True)
    )


def _match_suffix_components(
    target: PathParts, pattern: tuple[str, ...], *, case_sensitive: bool
) -> bool:
    k = len(pattern)
    if len(target) < k:
        return False
    return all(
        _match_component(comp, pat, case_sensitive=case_sensitive)
        for comp, pat in zip(target[-k:], pattern, strict=True)
    )


def _match_recursive_components(
    target: PathParts, pattern: tuple[str, ...], *, case_sensitive: bool, prefix: bool = False
) -> bool:
    """DP component matcher where '**' matches zero or more whole components."""
    m = len(pattern)
    dp = [False] * (m + 1)
    dp[0] = True
    for j in range(1, m + 1):
        dp[j] = dp[j - 1] and pattern[j - 1] == "**"

    for comp in target:
        next_dp = [False] * (m + 1)
        for j in range(1, m + 1):
            pat = pattern[j - 1]
            if pat == "**":
                next_dp[j] = next_dp[j - 1] or dp[j]
            else:
                next_dp[j] = dp[j - 1] and _match_component(
                    comp, pat, case_sensitive=case_sensitive
                )
        dp = next_dp
    return any(dp[:m]) if prefix else dp[m]


def compute_ruleset_fingerprint(
    rules: tuple[CompiledRule, ...],
    drop_folder_uuids: frozenset[str],
    *,
    case_sensitive: bool,
) -> str:
    """Compute a deterministic SHA-256 hex digest of the normalized ruleset."""
    payload = {
        "case_sensitive": case_sensitive,
        "drop_folder_uuids": sorted(drop_folder_uuids),
        "rules": [
            {
                "components": list(rule.components),
                "dir_only": rule.dir_only,
                "kind": rule.kind,
                "raw_pattern": rule.raw_pattern,
            }
            for rule in rules
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def _validate_drop_folder_uuids(uuids: Iterable[str]) -> frozenset[str]:
    result: set[str] = set()
    for folder_uuid in uuids:
        if not folder_uuid or "\x00" in folder_uuid or "/" in folder_uuid or "\\" in folder_uuid:
            raise ArqRuleError("Invalid folder UUID in drop_folder_uuids")
        result.add(folder_uuid)
    return frozenset(result)


@dataclass(frozen=True, slots=True)
class RuleSet:
    rules: tuple[CompiledRule, ...]
    drop_folder_uuids: frozenset[str] = frozenset()
    case_sensitive: bool = True
    fingerprint: str = ""
    protected: RuleSet | None = None
    allowed_patterns: RuleSet | None = None
    allowed_literals: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.case_sensitive and any("?" in rule.raw_pattern for rule in self.rules):
            raise ArqRuleError("'?' is unsupported in case-insensitive mode")
        expected = compute_ruleset_fingerprint(
            self.rules,
            self.drop_folder_uuids,
            case_sensitive=self.case_sensitive,
        )
        for path in self.allowed_literals:
            _validate_text(path)
            parse_posix_parts(path, require_absolute=True)
            if any(char in path for char in "*?["):
                raise ArqRuleError(
                    "Expected wildcard-free literal; use --allow-protected-removal-pattern"
                )
            expected = hashlib.sha256(f"{expected}:literal:{path}".encode()).hexdigest()
        for label, policy in (
            ("protected", self.protected),
            ("allowed_patterns", self.allowed_patterns),
        ):
            if policy is not None:
                if policy.case_sensitive != self.case_sensitive:
                    raise ArqRuleError("Inconsistent protection case sensitivity")
                expected = hashlib.sha256(
                    f"{expected}:{label}:{policy.fingerprint}".encode()
                ).hexdigest()
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", expected)
        elif self.fingerprint != expected:
            raise ArqRuleError("RuleSet fingerprint does not match rules")

    @classmethod
    def from_patterns(
        cls,
        patterns: Sequence[str],
        *,
        drop_folder_uuids: Iterable[str] = (),
        case_sensitive: bool = True,
        protected_patterns: Sequence[str] = (),
        allow_protected_removal: Sequence[str] = (),
        allow_protected_removal_patterns: Sequence[str] = (),
    ) -> RuleSet:
        unique: dict[str, CompiledRule] = {}
        for pattern in patterns:
            key = pattern if case_sensitive or not pattern.isascii() else pattern.lower()
            unique.setdefault(key, _compile_rule(pattern))
        compiled = tuple(unique.values())
        dropped = _validate_drop_folder_uuids(drop_folder_uuids)
        return cls(
            rules=compiled,
            drop_folder_uuids=dropped,
            case_sensitive=case_sensitive,
            protected=cls.from_patterns(protected_patterns, case_sensitive=case_sensitive)
            if protected_patterns
            else None,
            allowed_literals=tuple(dict.fromkeys(allow_protected_removal)),
            allowed_patterns=cls.from_patterns(
                allow_protected_removal_patterns, case_sensitive=case_sensitive
            )
            if allow_protected_removal_patterns
            else None,
        )

    @classmethod
    def from_file(
        cls,
        path: Path,
        *,
        drop_folder_uuids: Iterable[str] = (),
        case_sensitive: bool = True,
    ) -> RuleSet:
        with open_regular_file(path) as stream:
            data = stream.read(_MAX_RULES_BYTES + 1)
        if len(data) > _MAX_RULES_BYTES:
            raise ArqRuleError("Rules file exceeds 4 MiB")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ArqRuleError("Rules file is not valid UTF-8") from exc
        patterns: list[str] = []
        for line in text.replace("\r\n", "\n").split("\n"):
            _validate_text(line)
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            patterns.append(line)
        return cls.from_patterns(
            patterns,
            drop_folder_uuids=drop_folder_uuids,
            case_sensitive=case_sensitive,
        )

    def _rule_matches(self, rule: CompiledRule, abs_parts: PathParts, rel_parts: PathParts) -> bool:
        cs = self.case_sensitive
        if rule.kind == "basename":
            return bool(abs_parts) and _match_component(
                abs_parts[-1], rule.components[0], case_sensitive=cs
            )
        if rule.kind == "relative_suffix":
            return _match_suffix_components(
                abs_parts, rule.components, case_sensitive=cs
            ) or _match_suffix_components(rel_parts, rule.components, case_sensitive=cs)
        if rule.kind == "absolute":
            return _match_exact_components(abs_parts, rule.components, case_sensitive=cs)
        # rule.kind == "recursive"
        if rule.is_anchored:
            return _match_recursive_components(abs_parts, rule.components, case_sensitive=cs)
        unanchored_pattern = (
            rule.components if rule.components[0] == "**" else ("**", *rule.components)
        )
        return _match_recursive_components(
            abs_parts, unanchored_pattern, case_sensitive=cs
        ) or _match_recursive_components(rel_parts, unanchored_pattern, case_sensitive=cs)

    def authorization(self, path: LogicalPath, *, is_dir: bool | None) -> str | None:
        raw = "/" + "/".join(path.absolute)
        if raw in self.allowed_literals:
            return raw
        if self.allowed_patterns:
            match = self.allowed_patterns.match(path.absolute, path.relative, is_dir=is_dir)
            if match:
                return match.raw_pattern
        return None

    def could_match_new_descendant(self, absolute: PathParts) -> bool:
        """Could an absent child tree have contained an independent match?"""
        return any(
            (rule.components[-1] != "**" or not self._rule_matches(rule, absolute, ()))
            and (
                not rule.is_anchored
                or _match_recursive_components(
                    absolute, rule.components, case_sensitive=self.case_sensitive, prefix=True
                )
            )
            for rule in self.rules
        )

    def matching_rules(
        self, path: LogicalPath, *, is_dir: bool | None, possible_descendants: bool = False
    ) -> frozenset[CompiledRule]:
        return frozenset(
            rule
            for rule in self.rules
            if (not rule.dir_only or is_dir is not False)
            and (
                self._rule_matches(rule, path.absolute, path.relative)
                or (
                    possible_descendants
                    and is_dir is not False
                    and rule.is_anchored
                    and _match_recursive_components(
                        path.absolute,
                        rule.components,
                        case_sensitive=self.case_sensitive,
                        prefix=True,
                    )
                )
            )
        )

    def match(
        self, abs_parts: PathParts, rel_parts: PathParts, *, is_dir: bool | None = None
    ) -> CompiledRule | None:
        """is_dir=None means the node type is unknown; directory-only rules then match."""
        for rule in self.rules:
            if rule.dir_only and is_dir is False:
                continue
            if self._rule_matches(rule, abs_parts, rel_parts):
                return rule
        return None

    def match_or_ancestor(
        self, abs_parts: PathParts, rel_parts: PathParts, *, is_dir: bool | None = None
    ) -> CompiledRule | None:
        """Ancestors are directories by definition; is_dir describes only the full path."""
        if not abs_parts:
            if not rel_parts:
                return self.match((), (), is_dir=is_dir)
            for depth in range(1, len(rel_parts) + 1):
                kind = is_dir if depth == len(rel_parts) else True
                matched = self.match((), rel_parts[:depth], is_dir=kind)
                if matched is not None:
                    return matched
            return None

        rel_is_suffix = (
            len(abs_parts) >= len(rel_parts)
            and abs_parts[len(abs_parts) - len(rel_parts) :] == rel_parts
        )
        base_len = len(abs_parts) - len(rel_parts) if rel_is_suffix else 0

        for depth in range(1, len(abs_parts) + 1):
            rel_prefix = (
                rel_parts[: max(0, depth - base_len)] if rel_is_suffix else rel_parts[:depth]
            )
            matched = self.match(
                abs_parts[:depth],
                rel_prefix,
                is_dir=is_dir if depth == len(abs_parts) else True,
            )
            if matched is not None:
                return matched
        return None

    def matches_root(self, folder_base: PathParts) -> CompiledRule | None:
        if not folder_base:
            return self.match((), (), is_dir=True)
        return self.match_or_ancestor(folder_base, (), is_dir=True)

    def should_drop_folder(self, folder_uuid: str) -> bool:
        return folder_uuid in self.drop_folder_uuids
