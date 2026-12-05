"""SARIF 2.1.0 import: rules, results, locations and a severity gate."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid sarif log"
STAGES = ("document", "runs", "rules", "results", "policy", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
LEVELS = ("none", "note", "warning", "error")
RANK = {"none": 0, "note": 1, "warning": 2, "error": 3}
KINDS = ("inSource", "external")
VERSION = "2.1.0"
MAX_RUNS = 4
MAX_RULES = 16
MAX_RESULTS = 32
MAX_LOCATIONS = 4
MAX_SUPPRESSIONS = 2
MAX_TEXT = 512
MAX_URI = 256
MAX_LINE = 10**7


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _ident(value):
    text = _text(value, 64)
    if any(char not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for char in text):
        raise ValueError(ERROR)
    return text


def _uri(value):
    text = _text(value, MAX_URI)
    return text


def canonical_sarif(document):
    """Serialize a SARIF log into the bytes a baseline compares."""
    return json.dumps(document, ensure_ascii=True).encode("ascii")


def digest_of(document):
    """Derive the lowercase hexadecimal digest of a SARIF log."""
    return hashlib.sha256(canonical_sarif(document)).hexdigest()


def profile(policy=DEFAULT_POLICY):
    """Report the vocabulary and the import budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "levels": list(LEVELS),
        "suppression_kinds": list(KINDS),
        "max_runs": MAX_RUNS,
        "max_rules": MAX_RULES,
        "max_results": MAX_RESULTS,
        "stages": list(STAGES),
    }


def parse_document(document):
    """Validate the log envelope and its version."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"version", "runs"}:
        raise ValueError(ERROR)
    runs = document["runs"]
    if not isinstance(runs, list) or not 1 <= len(runs) <= MAX_RUNS:
        raise ValueError(ERROR)
    return {
        "state": "document",
        "stage": "document",
        "stages": list(STAGES[:1]),
        "version": VERSION,
        "source": document,
        "runs": 0,
        "rules": [],
        "results": [],
        "counts": {},
        "policy": DEFAULT_POLICY,
    }


def check_runs(state):
    """Check each run driver and its rule table."""
    if state.get("state") != "document":
        return state
    drivers = []
    for run in state["source"]["runs"]:
        if not isinstance(run, dict) or set(run) != {"tool", "results"}:
            raise ValueError(ERROR)
        tool = run["tool"]
        if not isinstance(tool, dict) or set(tool) != {"driver"}:
            raise ValueError(ERROR)
        driver = tool["driver"]
        if not isinstance(driver, dict) or set(driver) != {"name", "version", "rules"}:
            raise ValueError(ERROR)
        name = _text(driver["name"], 64)
        version = _text(driver["version"], 32)
        raw_rules = driver["rules"]
        if not isinstance(raw_rules, list) or len(raw_rules) > MAX_RULES:
            raise ValueError(ERROR)
        rules = []
        seen = []
        for entry in raw_rules:
            if not isinstance(entry, dict) or set(entry) != {"id", "defaultConfiguration"}:
                raise ValueError(ERROR)
            ident = _ident(entry["id"])
            seen.append(ident)
            configuration = entry["defaultConfiguration"]
            if not isinstance(configuration, dict) or set(configuration) != {"level"}:
                raise ValueError(ERROR)
            level = _text(configuration["level"], 8)
            rules.append({"id": ident, "level": level})
        drivers.append(
            {
                "name": name,
                "version": version,
                "rules": sorted(rules, key=lambda item: item["id"]),
            }
        )
    out = dict(state)
    out["drivers"] = drivers
    out["rules"] = sorted(
        {rule["id"] for driver in drivers for rule in driver["rules"]}
    )
    out["state"] = "runs"
    out["stage"] = "runs"
    out["stages"] = list(STAGES[:3])
    return out


def check_results(state):
    """Check results, their rule references, locations and suppressions."""
    if state.get("state") != "runs":
        return state
    known = set(state["rules"])
    entries = []
    fingerprints = []
    for run in state["source"]["runs"]:
        raw = run["results"]
        if not isinstance(raw, list) or len(raw) > MAX_RESULTS:
            raise ValueError(ERROR)
        for entry in raw:
            if not isinstance(entry, dict):
                raise ValueError(ERROR)
            allowed = {"ruleId", "level", "message", "locations"}
            if not allowed <= set(entry):
                raise ValueError(ERROR)
            if not set(entry) <= allowed | {"suppressions", "partialFingerprints"}:
                raise ValueError(ERROR)
            rule = _ident(entry["ruleId"])
            level = _text(entry["level"], 8)
            if level not in LEVELS:
                raise ValueError(ERROR)
            message = entry["message"]
            if not isinstance(message, dict) or set(message) != {"text"}:
                raise ValueError(ERROR)
            text = _text(message["text"], MAX_TEXT)
            raw_locations = entry["locations"]
            if not isinstance(raw_locations, list) or not 1 <= len(raw_locations) <= MAX_LOCATIONS:
                raise ValueError(ERROR)
            locations = []
            for item in raw_locations:
                if not isinstance(item, dict) or set(item) != {"physicalLocation"}:
                    raise ValueError(ERROR)
                physical = item["physicalLocation"]
                if not isinstance(physical, dict) or set(physical) != {"artifactLocation", "region"}:
                    raise ValueError(ERROR)
                artifact = physical["artifactLocation"]
                if not isinstance(artifact, dict) or set(artifact) != {"uri"}:
                    raise ValueError(ERROR)
                region = physical["region"]
                if not isinstance(region, dict) or set(region) != {"startLine", "endLine"}:
                    raise ValueError(ERROR)
                start = _count(region["startLine"], 1, MAX_LINE)
                end = _count(region["endLine"], 1, MAX_LINE)
                locations.append(
                    {"uri": _uri(artifact["uri"]), "startLine": start, "endLine": end}
                )
            suppressions = entry.get("suppressions", [])
            if not isinstance(suppressions, list) or len(suppressions) > MAX_SUPPRESSIONS:
                raise ValueError(ERROR)
            clean_suppressions = []
            for item in suppressions:
                if not isinstance(item, dict) or set(item) != {"kind"}:
                    raise ValueError(ERROR)
                kind = _text(item["kind"], 16)
                if kind not in KINDS:
                    raise ValueError(ERROR)
                clean_suppressions.append({"kind": kind})
            fingerprint = ""
            if "partialFingerprints" in entry:
                prints = entry["partialFingerprints"]
                if not isinstance(prints, dict) or set(prints) != {"primary"}:
                    raise ValueError(ERROR)
                fingerprint = _text(prints["primary"], 128)
                if any(char not in "0123456789abcdef" for char in fingerprint):
                    raise ValueError(ERROR)
                fingerprints.append(fingerprint)
            entries.append(
                {
                    "rule": rule,
                    "level": level,
                    "text": text,
                    "locations": sorted(locations, key=lambda item: (item["uri"], item["startLine"])),
                    "suppressions": clean_suppressions,
                    "fingerprint": fingerprint,
                }
            )
    entries.sort(key=lambda item: (item["rule"], item["locations"][0]["uri"], item["level"]))
    out = dict(state)
    out["results"] = entries
    counts = {level: 0 for level in LEVELS}
    for item in entries:
        counts[item["level"]] += 1
    out["counts"] = counts
    out["state"] = "results"
    out["stage"] = "results"
    out["stages"] = list(STAGES[:4])
    return out


def judge_policy(state, policy=DEFAULT_POLICY, gate="warning", baseline=()):
    """Judge the severity gate, the baseline and the suppression rule."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if gate not in LEVELS:
        raise ValueError(ERROR)
    if state.get("state") != "results":
        return state
    if not isinstance(baseline, (tuple, list, set)):
        raise ValueError(ERROR)
    known = set(baseline)
    limit = RANK[gate]
    offenders = []
    for item in state["results"]:
        if item["suppressions"]:
            continue
        if policy == "strict" and item["fingerprint"] and item["fingerprint"] in known:
            continue
        if RANK.get(item["level"], 0) >= limit:
            offenders.append(
                {
                    "rule": item["rule"],
                    "level": item["level"],
                    "uri": item["locations"][0]["uri"],
                    "line": item["locations"][0]["startLine"],
                }
            )
    if policy == "strict" and offenders:
        raise ValueError(ERROR)
    offenders.sort(key=lambda item: (item["rule"], item["uri"], item["line"]))
    out = dict(state)
    out["offenders"] = offenders
    out["gate"] = gate
    out["known"] = sorted(known)
    out["policy"] = policy
    out["state"] = "judged"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:5])
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "runs": 0,
        "rules": [],
        "counts": {},
        "offenders": [],
    }


def run_import(document, policy=DEFAULT_POLICY, gate="warning", baseline=()):
    """Walk document, runs, rules, results, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_document(document)
    except ValueError:
        return _reject("document", "malformed_document")
    try:
        runs = check_runs(parsed)
    except ValueError:
        return _reject("rules", "malformed_run")
    try:
        results = check_results(runs)
    except ValueError:
        return _reject("results", "malformed_result")
    try:
        judged = judge_policy(results, policy, gate, baseline)
    except ValueError:
        return _reject("policy", "policy_denied")
    return {
        "state": "imported",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "runs": len(parsed["source"]["runs"]),
        "rules": list(judged["rules"]),
        "counts": dict(judged["counts"]),
        "offenders": [dict(item) for item in judged["offenders"]],
        "gate": judged["gate"],
        "policy": policy,
    }