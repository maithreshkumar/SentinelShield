from __future__ import annotations

import html
import json
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml

from sentinelshield.models import (
    Classification,
    Decision,
    DetectionCategory,
    InspectionResult,
    InspectionSurface,
    RuleDefinition,
    RuleMatch,
)

_CATEGORY_PRIORITY: dict[DetectionCategory, int] = {
    DetectionCategory.COMMAND_INJECTION: 1,
    DetectionCategory.LFI: 2,
    DetectionCategory.SQL_INJECTION: 3,
    DetectionCategory.XSS: 4,
    DetectionCategory.DIRECTORY_TRAVERSAL: 5,
}

_SURFACE_PRIORITY: dict[InspectionSurface, int] = {
    InspectionSurface.url: 1,
    InspectionSurface.query: 2,
    InspectionSurface.body: 3,
    InspectionSurface.headers: 4,
}

_SQL_INLINE_COMMENT_RE = re.compile(r"/\*(?:[^*]|\*(?!/))*+\*/")


def _strip_sql_comments(text: str, repl: str = "") -> str:
    first_open = text.find("/*")
    if first_open == -1:
        return text
    last_close = text.rfind("*/", first_open + 2)
    if last_close == -1:
        return text
    prefix = text[: last_close + 2]
    suffix = text[last_close + 2 :]
    return _SQL_INLINE_COMMENT_RE.sub(repl, prefix) + suffix


@dataclass(frozen=True)
class _CompiledRule:
    definition: RuleDefinition
    regex: re.Pattern[str]
    target_surfaces: frozenset[InspectionSurface]


def _format_evidence(matched_text: str, max_len: int = 160) -> str:
    cleaned = matched_text.replace("\x00", "\\x00").replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _build_variants(
    raw: str,
    *,
    plus_as_space: bool,
    normalize_slashes: bool,
) -> list[str]:
    if not raw:
        return []

    candidates: list[str] = [raw]

    # Multi-pass URL decoding (up to 2 passes)
    current = raw
    for pass_idx in range(2):
        if pass_idx == 0 and plus_as_space:
            decoded = urllib.parse.unquote_plus(current)
        else:
            decoded = urllib.parse.unquote(current)
        if decoded == current:
            break
        candidates.append(decoded)
        current = decoded

    # Multi-pass HTML entity decoding (up to 2 passes) on all candidates so far
    expanded: list[str] = []
    for item in candidates:
        expanded.append(item)
        cur_html = item
        for _ in range(2):
            unescaped = html.unescape(cur_html)
            if unescaped == cur_html:
                break
            expanded.append(unescaped)
            cur_html = unescaped

    # Null-byte stripping (preserve original with \x00 for null-byte detection AND strip)
    with_null_variants: list[str] = []
    for item in expanded:
        with_null_variants.append(item)
        if "\x00" in item:
            with_null_variants.append(item.replace("\x00", ""))

    # Backslash-to-slash normalization (preserves '..' so traversal evidence is intact)
    if normalize_slashes:
        slash_variants: list[str] = []
        for item in with_null_variants:
            slash_variants.append(item)
            if "\\" in item:
                slash_variants.append(item.replace("\\", "/"))
    else:
        slash_variants = with_null_variants

    # SQL inline comment de-obfuscation
    final_candidates: list[str] = []
    for item in slash_variants:
        final_candidates.append(item)
        if "/*" in item and "*/" in item:
            stripped_empty = _strip_sql_comments(item, "")
            if stripped_empty != item:
                final_candidates.append(stripped_empty)
                final_candidates.append(_strip_sql_comments(item, " "))

    # Deduplicate preserving order, skipping empty strings
    seen: set[str] = set()
    result: list[str] = []
    for item in final_candidates:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _collect_json_strings(value: Any, out: list[str]) -> None:
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if current:
                out.append(current)
        elif isinstance(current, dict):
            for k, v in reversed(list(current.items())):
                stack.append(v)
                if isinstance(k, str) and k:
                    stack.append(k)
        elif isinstance(current, (list, tuple)):
            for item in reversed(current):
                stack.append(item)


class InspectionEngine:
    """Signature-based HTTP request inspection engine."""

    def __init__(self, rules_path: Path | str, suspicious_action: str = "allow") -> None:
        if suspicious_action not in ("allow", "block"):
            raise ValueError(f"Invalid suspicious_action: {suspicious_action!r}")

        self.rules_path = Path(rules_path)
        self.suspicious_action = suspicious_action
        self.rules: list[RuleDefinition] = []
        self._compiled_rules: list[_CompiledRule] = []
        self._load_rules(self.rules_path)

    def _load_rules(self, path: Path) -> None:
        raw_text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
        if isinstance(data, dict):
            raw_rules = data.get("rules", [])
        elif isinstance(data, list):
            raw_rules = data
        else:
            raise ValueError(f"Unsupported rules YAML structure in {path}")

        if not isinstance(raw_rules, list):
            raise ValueError(f"Rules entry in {path} must be a list")

        rules: list[RuleDefinition] = []
        compiled: list[_CompiledRule] = []
        for entry in raw_rules:
            rule_def = RuleDefinition.model_validate(entry)
            try:
                regex = re.compile(rule_def.pattern)
            except re.error as exc:
                raise ValueError(f"Invalid regex in rule {rule_def.rule_id}: {exc}") from exc

            target_surfaces = frozenset(InspectionSurface(t) for t in rule_def.targets)
            rules.append(rule_def)
            compiled.append(
                _CompiledRule(
                    definition=rule_def,
                    regex=regex,
                    target_surfaces=target_surfaces,
                )
            )

        self.rules = rules
        self._compiled_rules = compiled

    def _extract_surface_variants(
        self,
        path: str,
        query_params: Mapping[str, str] | Sequence[tuple[str, str]] | None,
        headers: Mapping[str, str] | None,
        body: bytes | str,
    ) -> dict[InspectionSurface, list[str]]:
        surfaces: dict[InspectionSurface, list[str]] = {
            InspectionSurface.url: [],
            InspectionSurface.query: [],
            InspectionSurface.headers: [],
            InspectionSurface.body: [],
        }

        # 1. URL path
        if path:
            surfaces[InspectionSurface.url].extend(
                _build_variants(path, plus_as_space=False, normalize_slashes=True)
            )

        # 2. Query parameters
        if query_params:
            if hasattr(query_params, "multi_items"):
                items = list(query_params.multi_items())  # type: ignore[union-attr]
            elif isinstance(query_params, Mapping):
                items = list(query_params.items())
            else:
                items = list(query_params)

            for key, val in items:
                if key:
                    surfaces[InspectionSurface.query].extend(
                        _build_variants(str(key), plus_as_space=True, normalize_slashes=True)
                    )
                if val:
                    surfaces[InspectionSurface.query].extend(
                        _build_variants(str(val), plus_as_space=True, normalize_slashes=True)
                    )

        # 3. Headers
        content_type = ""
        if headers:
            for key, val in headers.items():
                key_lower = str(key).lower()
                val_str = str(val)
                if key_lower == "content-type":
                    content_type = val_str.lower()
                if not val_str:
                    continue

                surfaces[InspectionSurface.headers].extend(
                    _build_variants(val_str, plus_as_space=False, normalize_slashes=True)
                )

                if key_lower == "cookie":
                    for part in val_str.split(";"):
                        cookie_part = part.strip()
                        if not cookie_part:
                            continue
                        if "=" in cookie_part:
                            c_name, c_val = cookie_part.split("=", 1)
                            if c_name.strip():
                                surfaces[InspectionSurface.headers].extend(
                                    _build_variants(
                                        c_name.strip(),
                                        plus_as_space=False,
                                        normalize_slashes=True,
                                    )
                                )
                            if c_val.strip():
                                surfaces[InspectionSurface.headers].extend(
                                    _build_variants(
                                        c_val.strip(),
                                        plus_as_space=False,
                                        normalize_slashes=True,
                                    )
                                )
                        else:
                            surfaces[InspectionSurface.headers].extend(
                                _build_variants(
                                    cookie_part,
                                    plus_as_space=False,
                                    normalize_slashes=True,
                                )
                            )

        # 4. Body
        if isinstance(body, bytes):
            body_str = body.decode("utf-8", errors="replace")
        else:
            body_str = body or ""

        if body_str.strip():
            stripped_body = body_str.lstrip()
            if "application/json" in content_type or (
                not content_type and stripped_body.startswith(("{", "["))
            ):
                try:
                    parsed_json = json.loads(body_str)
                except (json.JSONDecodeError, RecursionError):
                    surfaces[InspectionSurface.body].extend(
                        _build_variants(body_str, plus_as_space=False, normalize_slashes=True)
                    )
                else:
                    json_strings: list[str] = []
                    _collect_json_strings(parsed_json, json_strings)
                    for item in json_strings:
                        surfaces[InspectionSurface.body].extend(
                            _build_variants(item, plus_as_space=False, normalize_slashes=True)
                        )
            elif "application/x-www-form-urlencoded" in content_type:
                pairs = urllib.parse.parse_qsl(body_str, keep_blank_values=True)
                if pairs:
                    for key, val in pairs:
                        if key:
                            surfaces[InspectionSurface.body].extend(
                                _build_variants(key, plus_as_space=True, normalize_slashes=True)
                            )
                        if val:
                            surfaces[InspectionSurface.body].extend(
                                _build_variants(val, plus_as_space=True, normalize_slashes=True)
                            )
                else:
                    surfaces[InspectionSurface.body].extend(
                        _build_variants(body_str, plus_as_space=True, normalize_slashes=True)
                    )
            else:
                surfaces[InspectionSurface.body].extend(
                    _build_variants(body_str, plus_as_space=False, normalize_slashes=True)
                )

        # Deduplicate each surface list preserving order
        for surface, items in surfaces.items():
            if len(items) > 1:
                seen: set[str] = set()
                deduped: list[str] = []
                for item in items:
                    if item not in seen:
                        seen.add(item)
                        deduped.append(item)
                surfaces[surface] = deduped

        return surfaces

    def inspect_request(
        self,
        method: str,
        path: str,
        query_params: Mapping[str, str] | Sequence[tuple[str, str]] | None,
        headers: Mapping[str, str] | None,
        body: bytes | str = b"",
    ) -> InspectionResult:
        _ = method
        surface_variants = self._extract_surface_variants(path, query_params, headers, body)

        matched_rules: list[RuleMatch] = []
        seen_rule_surface: set[tuple[str, InspectionSurface]] = set()

        for compiled in self._compiled_rules:
            rule_def = compiled.definition
            for surface in (
                InspectionSurface.url,
                InspectionSurface.query,
                InspectionSurface.body,
                InspectionSurface.headers,
            ):
                if surface not in compiled.target_surfaces:
                    continue
                variants = surface_variants[surface]
                if not variants:
                    continue
                dedup_key = (rule_def.rule_id, surface)
                if dedup_key in seen_rule_surface:
                    continue

                for variant in variants:
                    match = compiled.regex.search(variant)
                    if match:
                        evidence = _format_evidence(match.group(0)) or _format_evidence(variant)
                        matched_rules.append(
                            RuleMatch(
                                rule_id=rule_def.rule_id,
                                name=rule_def.name,
                                category=rule_def.category,
                                severity=rule_def.severity,
                                surface=surface,
                                evidence=evidence,
                            )
                        )
                        seen_rule_surface.add(dedup_key)
                        break

        if not matched_rules:
            return InspectionResult(
                classification=Classification.normal,
                detection_category=DetectionCategory.NONE,
                matched_categories=[],
                matched_rules=[],
                matched_surface=InspectionSurface.none,
                decision=Decision.allow,
                evidence="",
            )

        malicious_matches = [m for m in matched_rules if m.severity == "malicious"]
        if malicious_matches:
            classification = Classification.malicious
            candidate_pool = malicious_matches
            decision = Decision.block
        else:
            classification = Classification.suspicious
            candidate_pool = matched_rules
            decision = (
                Decision.block if self.suspicious_action == "block" else Decision.allow
            )

        primary_match = min(
            candidate_pool,
            key=lambda m: (
                _CATEGORY_PRIORITY.get(m.category, 99),
                _SURFACE_PRIORITY.get(m.surface, 99),
            ),
        )

        # Preserve all unique matched categories ordered by priority then appearance
        unique_categories: list[DetectionCategory] = []
        for m in matched_rules:
            if m.category not in unique_categories:
                unique_categories.append(m.category)
        unique_categories.sort(key=lambda c: _CATEGORY_PRIORITY.get(c, 99))

        return InspectionResult(
            classification=classification,
            detection_category=primary_match.category,
            matched_categories=unique_categories,
            matched_rules=matched_rules,
            matched_surface=primary_match.surface,
            decision=decision,
            evidence=primary_match.evidence,
        )
