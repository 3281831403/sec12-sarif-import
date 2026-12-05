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
MIN_FINGERPRINT = 32
HEX = "0123456789abcdef"


class StageRejected(ValueError):
    """Validation failure that stops the pipeline at a named stage."""

    def __init__(self, stage, reason=ERROR):
        super().__init__(reason)
        self.stage = stage
        self.reason = reason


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
    if text.startswith("/") or "\\" in text:
        raise ValueError(ERROR)
    if any(segment == ".." for segment in text.split("/")):
        raise ValueError(ERROR)
    return text


def canonical_sarif(document):
    """Serialize a SARIF log into the canonical bytes a baseline compares."""
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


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
    version = document["version"]
    if not isinstance(version, str) or version != VERSION:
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
            raise StageRejected("runs")
        tool = run["tool"]
        if not isinstance(tool, dict) or set(tool) != {"driver"}:
            raise StageRejected("runs")
        driver = tool["driver"]
        if not isinstance(driver, dict) or set(driver) != {"name", "version", "rules"}:
            raise StageRejected("runs")
        try:
            name = _text(driver["name"], 64)
            version = _text(driver["version"], 32)
        except ValueError:
            raise StageRejected("runs")
        raw_rules = driver["rules"]
        if not isinstance(raw_rules, list) or len(raw_rules) > MAX_RULES:
            raise StageRejected("rules")
        rules = []
        seen = set()
        for entry in raw_rules:
            if not isinstance(entry, dict) or set(entry) != {"id", "defaultConfiguration"}:
                raise StageRejected("rules")
            try:
                ident = _ident(entry["id"])
            except ValueError:
                raise StageRejected("rules")
            if ident in seen:
                raise StageRejected("rules")
            seen.add(ident)
            configuration = entry["defaultConfiguration"]
            if not isinstance(configuration, dict) or set(configuration) != {"level"}:
                raise StageRejected("rules")
            level = _text(configuration["level"], 8)
            if level not in LEVELS:
                raise StageRejected("rules")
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
    drivers = state.get("drivers", [])
    entries = []
    seen_fingerprints = set()
    for run_index, run in enumerate(state["source"]["runs"]):
        raw = run["results"]
        if not isinstance(raw, list) or len(raw) > MAX_RESULTS:
            raise StageRejected("results")
        if run_index < len(drivers):
            run_rules = {rule["id"] for rule in drivers[run_index]["rules"]}
        else:
            run_rules = set(state["rules"])
        for entry in raw:
            if not isinstance(entry, dict):
                raise StageRejected("results")
            allowed = {"ruleId", "level", "message", "locations"}
            if not allowed <= set(entry):
                raise StageRejected("results")
            if not set(entry) <= allowed | {"suppressions", "partialFingerprints"}:
                raise StageRejected("results")
            try:
                rule = _ident(entry["ruleId"])
            except ValueError:
                raise StageRejected("results")
            if rule not in run_rules:
                raise StageRejected("results")
            level = _text(entry["level"], 8)
            if level not in LEVELS:
                raise StageRejected("results")
            message = entry["message"]
            if not isinstance(message, dict) or set(message) != {"text"}:
                raise StageRejected("results")
            text = _text(message["text"], MAX_TEXT)
            raw_locations = entry["locations"]
            if not isinstance(raw_locations, list) or not 1 <= len(raw_locations) <= MAX_LOCATIONS:
                raise StageRejected("results")
            locations = []
            for item in raw_locations:
                if not isinstance(item, dict) or set(item) != {"physicalLocation"}:
                    raise StageRejected("results")
                physical = item["physicalLocation"]
                if not isinstance(physical, dict) or set(physical) != {"artifactLocation", "region"}:
                    raise StageRejected("results")
                artifact = physical["artifactLocation"]
                if not isinstance(artifact, dict) or set(artifact) != {"uri"}:
                    raise StageRejected("results")
                region = physical["region"]
                if not isinstance(region, dict) or set(region) != {"startLine", "endLine"}:
                    raise StageRejected("results")
                try:
                    start = _count(region["startLine"], 1, MAX_LINE)
                    end = _count(region["endLine"], 1, MAX_LINE)
                    uri = _uri(artifact["uri"])
                except ValueError:
                    raise StageRejected("results")
                if end < start:
                    raise StageRejected("results")
                locations.append(
                    {"uri": uri, "startLine": start, "endLine": end}
                )
            suppressions = entry.get("suppressions", [])
            if not isinstance(suppressions, list) or len(suppressions) > MAX_SUPPRESSIONS:
                raise StageRejected("results")
            clean_suppressions = []
            for item in suppressions:
                if not isinstance(item, dict) or set(item) != {"kind"}:
                    raise StageRejected("results")
                kind = _text(item["kind"], 16)
                if kind not in KINDS:
                    raise StageRejected("results")
                clean_suppressions.append({"kind": kind})
            fingerprint = ""
            if "partialFingerprints" in entry:
                prints = entry["partialFingerprints"]
                if not isinstance(prints, dict) or set(prints) != {"primary"}:
                    raise StageRejected("results")
                try:
                    fingerprint = _text(prints["primary"], 128)
                except ValueError:
                    raise StageRejected("results")
                if len(fingerprint) < MIN_FINGERPRINT or any(
                    char not in HEX for char in fingerprint
                ):
                    raise StageRejected("results")
                if fingerprint in seen_fingerprints:
                    raise StageRejected("results")
                seen_fingerprints.add(fingerprint)
            locations.sort(
                key=lambda item: (item["uri"], item["startLine"], item["endLine"])
            )
            entries.append(
                {
                    "rule": rule,
                    "level": level,
                    "text": text,
                    "locations": locations,
                    "suppressions": clean_suppressions,
                    "fingerprint": fingerprint,
                }
            )
    entries.sort(
        key=lambda item: (
            item["rule"],
            item["locations"][0]["uri"],
            item["locations"][0]["startLine"],
            RANK[item["level"]],
            item["text"],
            item["fingerprint"],
            tuple(
                (location["uri"], location["startLine"], location["endLine"])
                for location in item["locations"]
            ),
        )
    )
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
    try:
        known = set(baseline)
    except TypeError:
        raise ValueError(ERROR)
    limit = RANK[gate]
    offenders = []
    for item in state["results"]:
        if item["suppressions"]:
            continue
        fingerprint = item.get("fingerprint", "")
        if policy == "relaxed" and fingerprint and fingerprint in known:
            continue
        if RANK[item["level"]] > limit:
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
    except StageRejected as exc:
        return _reject(exc.stage, "malformed_document")
    except ValueError:
        return _reject("document", "malformed_document")
    try:
        runs = check_runs(parsed)
    except StageRejected as exc:
        return _reject(exc.stage, "malformed_run")
    except ValueError:
        return _reject("rules", "malformed_run")
    try:
        results = check_results(runs)
    except StageRejected as exc:
        return _reject(exc.stage, "malformed_result")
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