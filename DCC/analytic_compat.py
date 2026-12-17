"""Readers that adapt Microsoft analytics to the DCC's normalized rule shape."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


_KQL_STRING_OR_COMMENT = re.compile(
    r'@"(?:""|[^"])*"|"(?:\\.|[^"\\])*"|\'(?:\'\'|[^\'])*\'|//[^\r\n]*',
    re.DOTALL,
)
_KQL_IDENTIFIER = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_KQL_FIELD_REFERENCE = re.compile(r"(?<![\w$])(?:[A-Za-z_][A-Za-z0-9_]*\.)*[A-Za-z_][A-Za-z0-9_]*")
_KQL_STOPWORDS = {
    "and",
    "ago",
    "between",
    "contains",
    "contains_cs",
    "endswith",
    "endswith_cs",
    "false",
    "has",
    "has_all",
    "has_any",
    "has_cs",
    "hasprefix",
    "hassuffix",
    "in",
    "in~",
    "isnotnull",
    "isnull",
    "by",
    "join",
    "matches",
    "not",
    "on",
    "or",
    "startswith",
    "startswith_cs",
    "true",
    "typeof",
}
_KQL_FUNCTIONS = {
    "array_length",
    "bin",
    "datetime",
    "iff",
    "indexof",
    "isnotempty",
    "isnotnull",
    "isnull",
    "make_set",
    "now",
    "substring",
    "tolower",
    "toupper",
    "tostring",
}
_KQL_PIPE_OPERATORS = {
    "as",
    "consume",
    "count",
    "distinct",
    "evaluate",
    "extend",
    "facet",
    "find",
    "fork",
    "getschema",
    "invoke",
    "join",
    "limit",
    "lookup",
    "make-series",
    "mv-apply",
    "mv-expand",
    "order",
    "parse",
    "partition",
    "project",
    "project-away",
    "project-keep",
    "project-rename",
    "project-reorder",
    "render",
    "sample",
    "search",
    "serialize",
    "sort",
    "summarize",
    "take",
    "top",
    "top-hitters",
    "union",
    "where",
}
_DEFENDER_XDR_TABLES = (
    "AADSignInEventsBeta",
    "AADSpnSignInEventsBeta",
    "AgentsInfo",
    "AlertEvidence",
    "AlertInfo",
    "BehaviorEntities",
    "BehaviorInfo",
    "CallActivityEvents",
    "CampaignInfo",
    "CloudAppEvents",
    "CloudAuditEvents",
    "CloudDnsEvents",
    "CloudKeyVaultEvents",
    "CloudPolicyEnforcementEvents",
    "CloudProcessEvents",
    "CloudStorageAggregatedEvents",
    "DataSecurityBehaviors",
    "DataSecurityEvents",
    "DeviceBaselineComplianceAssessment",
    "DeviceBaselineComplianceAssessmentKB",
    "DeviceBaselineComplianceProfiles",
    "DeviceEvents",
    "DeviceFileCertificateInfo",
    "DeviceFileEvents",
    "DeviceImageLoadEvents",
    "DeviceInfo",
    "DeviceLogonEvents",
    "DeviceNetworkEvents",
    "DeviceNetworkInfo",
    "DeviceProcessEvents",
    "DeviceRegistryEvents",
    "DeviceTvmBrowserExtensions",
    "DeviceTvmBrowserExtensionsKB",
    "DeviceTvmCertificateInfo",
    "DeviceTvmHardwareFirmware",
    "DeviceTvmInfoGathering",
    "DeviceTvmInfoGatheringKB",
    "DeviceTvmSecureConfigurationAssessment",
    "DeviceTvmSecureConfigurationAssessmentKB",
    "DeviceTvmSoftwareEvidenceBeta",
    "DeviceTvmSoftwareInventory",
    "DeviceTvmSoftwareVulnerabilities",
    "DeviceTvmSoftwareVulnerabilitiesKB",
    "DisruptionAndResponseEvents",
    "EmailAttachmentInfo",
    "EmailEvents",
    "EmailPostDeliveryEvents",
    "EmailUrlInfo",
    "EntraIdSignInEvents",
    "EntraIdSpnSignInEvents",
    "ExposureGraphEdges",
    "ExposureGraphNodes",
    "FileMaliciousContentInfo",
    "GraphAPIAuditEvents",
    "IdentityAccountInfo",
    "IdentityDirectoryEvents",
    "IdentityEvents",
    "IdentityInfo",
    "IdentityLogonEvents",
    "IdentityQueryEvents",
    "MessageContents",
    "MessageEvents",
    "MessagePostDeliveryEvents",
    "MessageUrlInfo",
    "OAuthAppInfo",
    "UrlClickEvents",
)
_DEFENDER_XDR_TABLE_NAMES = frozenset(table.lower() for table in _DEFENDER_XDR_TABLES)
_DEFENDER_XDR_TABLE_LOOKUP = {table.lower(): table for table in _DEFENDER_XDR_TABLES}
_TABLE_LOGSOURCES = {
    "deviceprocessevents": ("process_creation", "", "windows"),
    "devicenetworkevents": ("network_connection", "", "windows"),
    "devicefileevents": ("file_event", "", "windows"),
    "deviceregistryevents": ("registry_event", "", "windows"),
    "devicelogonevents": ("logon", "", "windows"),
    "deviceevents": ("", "", "windows"),
    "securityevent": ("", "security", "windows"),
    "commonsecuritylog": ("", "cef", ""),
    "syslog": ("", "syslog", "linux"),
    "azureactivity": ("", "azureactivity", ""),
    "asimprocesseventlogs": ("process_creation", "", ""),
    "asimauthenticationeventlogs": ("logon", "", ""),
    "asimnetworksessionlogs": ("network_connection", "", ""),
    "asimdnsactivitylogs": ("dns_query", "", ""),
    "asimfileeventlogs": ("file_event", "", ""),
    "asimregistryeventlogs": ("registry_event", "", ""),
    "_asim_processevent": ("process_creation", "", "windows"),
    "_asim_networksession": ("network_connection", "", "windows"),
    "_asim_fileevent": ("file_event", "", "windows"),
    "_asim_registryevent": ("registry_event", "", "windows"),
}


def extract_microsoft_rules(path: Path) -> list[dict[str, Any]]:
    """Load Microsoft Sentinel JSON or Defender custom-detection Bicep rules."""
    if path.suffix.lower() == ".json":
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        candidates = _find_json_rules(raw)
    elif path.suffix.lower() == ".bicep":
        candidates = _parse_bicep_resources(path.read_text(encoding="utf-8-sig"))
    else:
        raise ValueError(f"Unsupported Microsoft analytic format: {path.suffix}")

    rules = [_normalize_microsoft_rule(path, candidate) for candidate in candidates]
    rules = [rule for rule in rules if rule["detection_query"]]
    if not rules:
        raise ValueError(f"No supported Microsoft detection rules with a KQL query found in {path}.")

    for rule in rules:
        if len(rules) > 1:
            rule["analytic_file"] = f'{path.name}::{rule["rule_title"]}'
    return rules


def is_defender_xdr_table(table: str) -> bool:
    """Return whether a KQL table is part of the Defender XDR hunting schema."""
    return table.strip().lower() in _DEFENDER_XDR_TABLE_NAMES


def _find_json_rules(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, dict):
        raise ValueError("Microsoft analytic JSON must contain a JSON object.")

    resources = raw.get("resources")
    if isinstance(resources, list):
        candidates = [
            resource
            for resource in resources
            if isinstance(resource, dict) and _is_rule_resource(resource)
        ]
        if candidates:
            return candidates

    if _is_rule_resource(raw):
        return [raw]

    if _has_query(raw):
        return [raw]

    if isinstance(raw.get("properties"), dict) and _has_query(raw["properties"]):
        return [raw]
    raise ValueError("JSON does not contain a supported Sentinel or Defender detection rule.")


def _is_rule_resource(resource: dict[str, Any]) -> bool:
    resource_type = str(resource.get("type") or "").lower()
    properties = resource.get("properties")
    return (
        isinstance(properties, dict)
        and _has_query(properties)
        and (
            "alertrules" in resource_type
            or "detectionrules" in resource_type
            or str(resource.get("kind") or "").lower() in {"scheduled", "microsoftdefender"}
        )
    )


def _has_query(properties: dict[str, Any]) -> bool:
    query = properties.get("query") or properties.get("queryCondition")
    if isinstance(query, str):
        return bool(query.strip())
    return isinstance(query, dict) and any(
        isinstance(query.get(key), str) and query[key].strip()
        for key in ("queryText", "query")
    )


def _normalize_microsoft_rule(path: Path, raw: dict[str, Any]) -> dict[str, Any]:
    properties = raw.get("properties")
    if not isinstance(properties, dict):
        properties = raw

    query = _query_text(properties)
    if not query:
        raise ValueError(f"Detection rule in {path} does not contain a query.")

    fields = extract_kql_predicate_fields(query)
    title = (
        properties.get("displayName")
        or properties.get("name")
        or raw.get("displayName")
        or raw.get("name")
        or path.stem
    )
    technique_ids = _extract_technique_ids(properties)
    tables = extract_kql_tables(query)
    category, service, product = _infer_logsource(query, tables)
    expression = (
        {
            "type": "and",
            "children": [{"type": "field", "field": field} for field in fields],
        }
        if fields
        else {"type": "empty"}
    )

    return {
        "analytic_file": path.name,
        "analytic_path": str(path),
        "rule_title": str(title),
        "rule_logsource_product": product,
        "rule_logsource_category": category,
        "rule_logsource_service": service,
        "rule_tags": [],
        "attack_technique_ids": technique_ids,
        "detection_condition": "query",
        "detection_fields": fields,
        "detection_filters": [],
        "detection_values": {},
        "detection_blocks": {
            "query": {"role": "field", "expression": expression},
        },
        "detection_block_order": ["query"],
        "detection_query": query,
        "detection_tables": tables,
        "detection_source_format": _source_format(raw),
        "detection_status": _rule_status(properties),
        "detection_description": str(
            properties.get("description") or raw.get("description") or ""
        ),
        "detection_score_note": (
            "Microsoft KQL logic is not evaluated; scores use extracted predicate, join, and projected source fields."
        ),
    }


def _query_text(properties: dict[str, Any]) -> str:
    for key in ("query", "queryCondition"):
        value = properties.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, dict):
            for query_key in ("queryText", "query"):
                query = value.get(query_key)
                if isinstance(query, str) and query.strip():
                    return query.strip()
    return ""


def _source_format(raw: dict[str, Any]) -> str:
    resource_type = str(raw.get("type") or "").lower()
    if "detectionrules" in resource_type:
        return "Microsoft Defender custom detection"
    if "alertrules" in resource_type or str(raw.get("kind") or "").lower() == "scheduled":
        return "Microsoft Sentinel analytics rule"
    if raw.get("queryCondition") or raw.get("detectionAction"):
        return "Microsoft Defender custom detection"
    return "Microsoft Sentinel analytics rule"


def _rule_status(properties: dict[str, Any]) -> str:
    status = properties.get("status")
    if status:
        return str(status)
    enabled = properties.get("enabled")
    if isinstance(enabled, bool):
        return "enabled" if enabled else "disabled"
    return ""


def _extract_technique_ids(properties: dict[str, Any]) -> list[str]:
    values: list[str] = []

    def collect(value: Any, key: str = "") -> None:
        if key.lower() in {"technique", "techniques", "subtechniques", "tactics"}:
            if isinstance(value, str):
                values.append(value)
            elif isinstance(value, dict):
                for nested_key, nested in value.items():
                    collect(nested, nested_key)
            elif isinstance(value, list):
                for nested in value:
                    collect(nested, key)
        elif isinstance(value, dict):
            for nested_key, nested in value.items():
                collect(nested, nested_key)
        elif isinstance(value, list):
            for nested in value:
                collect(nested, key)

    collect(properties)

    technique_ids: list[str] = []
    for value in values:
        for match in re.finditer(r"(?<![A-Z0-9])T\d{4}(?:\.\d{3})?(?!\d)", value, re.I):
            technique_id = match.group().upper()
            if technique_id not in technique_ids:
                technique_ids.append(technique_id)
    return technique_ids


def _infer_logsource(query: str, tables: list[str]) -> tuple[str, str, str]:
    for table in tables:
        logsource = _TABLE_LOGSOURCES.get(table.lower())
        if logsource:
            return logsource
    if any(table.lower() in _DEFENDER_XDR_TABLE_NAMES and table.lower().startswith("device") for table in tables):
        return "", "", "windows"
    return "", "", ""


def _strip_kql_strings_and_comments(query: str) -> str:
    return _KQL_STRING_OR_COMMENT.sub(" ", query)


def extract_kql_tables(query: str) -> list[str]:
    """Extract KQL source table names without requiring a Sentinel table allowlist."""
    sanitized = _strip_kql_strings_and_comments(query)
    let_names = {
        match.group(1).lower()
        for match in re.finditer(r"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", sanitized, re.I)
    }
    candidates: list[tuple[int, str]] = []

    def add_candidate(candidate: str, position: int) -> None:
        table = candidate.strip()
        if table:
            candidates.append((position, table))

    for segment in re.finditer(r"[^|;]+", sanitized):
        source = _KQL_IDENTIFIER.search(segment.group())
        if source and source.group().lower() not in _KQL_PIPE_OPERATORS | {"let"}:
            add_candidate(source.group(), segment.start() + source.start())

    for match in re.finditer(
        r"\blet\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?:\(\s*)?([A-Za-z_][A-Za-z0-9_]*)",
        sanitized,
        re.I,
    ):
        candidate = match.group(1)
        if candidate.lower() not in _KQL_FUNCTIONS | _KQL_STOPWORDS | _KQL_PIPE_OPERATORS:
            add_candidate(candidate, match.start(1))

    for match in re.finditer(
        r"\b(?:join|lookup)(?:\s+kind\s*=\s*\w+)?\s*(?:\(\s*)?([A-Za-z_][A-Za-z0-9_]*)",
        sanitized,
        re.I,
    ):
        candidate = match.group(1)
        if candidate.lower() not in _KQL_PIPE_OPERATORS | _KQL_STOPWORDS:
            add_candidate(candidate, match.start(1))

    for match in re.finditer(r"\bunion\b([^|]*)", sanitized, re.I):
        arguments = re.sub(r"\b(?:kind\s*=\s*)?(?:inner|outer|isfuzzy\s*=\s*\w+)\b", " ", match.group(1), flags=re.I)
        arguments = re.sub(r"\bwithsource\s*=\s*\w+", " ", arguments, flags=re.I)
        for candidate in _KQL_IDENTIFIER.finditer(arguments):
            if candidate.group().lower() not in _KQL_PIPE_OPERATORS | _KQL_STOPWORDS:
                add_candidate(candidate.group(), match.start(1) + candidate.start())

    tables: list[str] = []
    for _, candidate in sorted(candidates):
        if candidate.lower() in let_names:
            continue
        table = _DEFENDER_XDR_TABLE_LOOKUP.get(candidate.lower(), candidate)
        if table.lower() not in {existing.lower() for existing in tables}:
            tables.append(table)
    return tables


def extract_kql_predicate_fields(query: str) -> list[str]:
    without_strings = _strip_kql_strings_and_comments(query)
    predicates = re.findall(
        r"(?:^|\|)\s*where\b(.*?)(?=[|;]|$)",
        without_strings,
        flags=re.IGNORECASE | re.DOTALL,
    )
    aliases: dict[str, list[str]] = {}
    for match in re.finditer(
        r"\bextend\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)(?=\||$)",
        without_strings,
        flags=re.IGNORECASE | re.DOTALL,
    ):
        aliases[match.group(1).lower()] = _expression_field_names(match.group(2))

    let_names = {
        match.group(1).lower()
        for match in re.finditer(r"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", without_strings, re.I)
    }
    fields: list[str] = []
    for predicate in predicates:
        for field in _expression_field_names(predicate):
            if field.lower() not in let_names:
                _append_expanded_field(field, aliases, fields)

    for match in re.finditer(r"\bjoin\b.*?\bon\b(.*?)(?=\||$)", without_strings, re.I | re.S):
        for field in _expression_field_names(match.group(1)):
            if field.lower() not in let_names:
                _append_expanded_field(field, aliases, fields)

    for definition in re.finditer(r"\blet\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*(.*?);", without_strings, re.I | re.S):
        for projection in re.finditer(r"\b(?:project|distinct)\b(.*?)(?=\||;|$)", definition.group(1), re.I | re.S):
            for field in _expression_field_names(projection.group(1)):
                if field.lower() not in let_names:
                    _append_expanded_field(field, aliases, fields)
    return fields


def _expression_field_names(expression: str) -> list[str]:
    fields: list[str] = []
    for match in _KQL_FIELD_REFERENCE.finditer(expression):
        field = match.group()
        normalized = field.rsplit(".", 1)[-1].lower()
        following = expression[match.end():].lstrip()
        if normalized in _KQL_STOPWORDS | _KQL_PIPE_OPERATORS or normalized in _KQL_FUNCTIONS:
            continue
        if following.startswith("("):
            continue
        if normalized in {"left", "right"}:
            continue
        if field not in fields:
            fields.append(field)
    return fields


def _append_expanded_field(field: str, aliases: dict[str, list[str]], output: list[str]) -> None:
    _append_expanded_field_once(field, aliases, output, set())


def _append_expanded_field_once(
    field: str,
    aliases: dict[str, list[str]],
    output: list[str],
    visited_aliases: set[str],
) -> None:
    alias_key = field.lower()
    alias_fields = aliases.get(alias_key)
    if alias_fields:
        if alias_key in visited_aliases:
            return
        visited_aliases.add(alias_key)
        for nested_field in alias_fields:
            _append_expanded_field_once(nested_field, aliases, output, visited_aliases)
    elif field not in output:
        output.append(field)


_BICEP_TOKEN = re.compile(
    r"(?P<triple>'''[\s\S]*?''')"
    r'|(?P<verbatim>@"(?:[^"]|"")*")'
    r'|(?P<double>"(?:\\.|[^"\\])*")'
    r"|(?P<single>'(?:''|[^'])*')"
    r"|(?P<line_comment>//[^\r\n]*)"
    r"|(?P<block_comment>/\*[\s\S]*?\*/)"
    r"|(?P<newline>\r?\n)"
    r"|(?P<identifier>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<number>\d+(?:\.\d+)?)"
    r"|(?P<symbol>[{}\[\]:,=])"
    r"|(?P<other>\S)"
)


def _parse_bicep_resources(source: str) -> list[dict[str, Any]]:
    tokens = [
        (match.lastgroup or "other", match.group())
        for match in _BICEP_TOKEN.finditer(source)
        if not (match.lastgroup or "").endswith("comment")
    ]
    resources: list[dict[str, Any]] = []
    index = 0
    while index < len(tokens):
        if tokens[index] != ("identifier", "resource"):
            index += 1
            continue
        cursor = index + 1
        while cursor < len(tokens) and tokens[cursor][1] not in {"=", "}"}:
            cursor += 1
        if cursor + 1 < len(tokens) and tokens[cursor] == ("symbol", "=") and tokens[cursor + 1] == ("symbol", "{"):
            parsed, next_index = _parse_bicep_value(tokens, cursor + 1)
            if isinstance(parsed, dict) and _has_query(parsed):
                resources.append(parsed)
            index = next_index
        else:
            index += 1
    return resources


def _parse_bicep_value(
    tokens: list[tuple[str, str]], index: int
) -> tuple[Any, int]:
    kind, value = tokens[index]
    if kind in {"triple", "verbatim", "double", "single"}:
        return _decode_bicep_string(kind, value), index + 1
    if value == "{":
        return _parse_bicep_object(tokens, index + 1)
    if value == "[":
        items: list[Any] = []
        cursor = index + 1
        while cursor < len(tokens):
            cursor = _skip_bicep_separators(tokens, cursor)
            if cursor >= len(tokens) or tokens[cursor][1] == "]":
                return items, cursor + 1
            item, next_cursor = _parse_bicep_value(tokens, cursor)
            if next_cursor <= cursor:
                return items, cursor + 1
            if item is not None:
                items.append(item)
            cursor = next_cursor
        raise ValueError("Unclosed array in Bicep detection rule.")
    if kind == "identifier":
        if value == "true":
            return True, index + 1
        if value == "false":
            return False, index + 1
        if value == "null":
            return None, index + 1
        return value, index + 1
    if kind == "number":
        return value, index + 1
    return None, _skip_bicep_expression(tokens, index)


def _parse_bicep_object(
    tokens: list[tuple[str, str]], index: int
) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {}
    cursor = index
    while cursor < len(tokens):
        cursor = _skip_bicep_separators(tokens, cursor)
        if cursor >= len(tokens):
            break
        if tokens[cursor][1] == "}":
            return result, cursor + 1

        kind, key_token = tokens[cursor]
        if kind not in {"identifier", "single", "double"}:
            cursor = _skip_bicep_expression(tokens, cursor)
            continue
        key = _decode_bicep_string(kind, key_token) if kind != "identifier" else key_token
        cursor += 1
        if cursor >= len(tokens) or tokens[cursor][1] != ":":
            cursor = _skip_bicep_expression(tokens, cursor)
            continue
        parsed, next_cursor = _parse_bicep_value(tokens, cursor + 1)
        if next_cursor <= cursor:
            cursor = _skip_bicep_expression(tokens, cursor + 1)
            continue
        result[str(key)] = parsed
        cursor = next_cursor
    raise ValueError("Unclosed object in Bicep detection rule.")


def _skip_bicep_separators(tokens: list[tuple[str, str]], index: int) -> int:
    while index < len(tokens) and tokens[index][1] in {",", "\n", "\r\n"}:
        index += 1
    return index


def _skip_bicep_expression(tokens: list[tuple[str, str]], index: int) -> int:
    stack: list[str] = []
    closing = {")": "(", "]": "[", "}": "{"}
    opening = {"(": ")", "[": "]", "{": "}"}
    while index < len(tokens):
        token = tokens[index][1]
        if not stack and token in {"\n", "\r\n", ",", "}"}:
            return index
        if token in opening:
            stack.append(token)
        elif token in closing:
            if not stack:
                return index
            if stack[-1] == closing[token]:
                stack.pop()
        index += 1
    return index


def _decode_bicep_string(kind: str, token: str) -> str:
    if kind == "triple":
        return token[3:-3]
    if kind == "verbatim":
        return token[2:-1].replace('""', '"')
    if kind == "single":
        return token[1:-1].replace("''", "'")
    try:
        decoded = json.loads(token)
    except json.JSONDecodeError:
        return token[1:-1]
    return decoded if isinstance(decoded, str) else str(decoded)
