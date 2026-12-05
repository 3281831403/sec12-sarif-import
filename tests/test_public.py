"""Public smoke tests for SARIF 2.1.0 import."""

from __future__ import annotations

import hashlib
import json

import pytest

from sarifimp import (
    STAGES,
    canonical_sarif,
    check_results,
    check_runs,
    digest_of,
    judge_policy,
    parse_document,
    profile,
    run_import,
)

FP = "a" * 32
FP2 = "b" * 32
RULES = [
    {"id": "rule.alpha", "defaultConfiguration": {"level": "warning"}},
    {"id": "rule.beta", "defaultConfiguration": {"level": "error"}},
]


def rule(ident="rule.alpha", level="warning"):
    return {"id": ident, "defaultConfiguration": {"level": level}}


def result(rule_id="rule.alpha", level="warning", uri="src/app.py", start=10, end=12, text="finding", **extra):
    entry = {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": start, "endLine": end},
                }
            }
        ],
    }
    entry.update(extra)
    return entry


def run(results=None, rules=None, name="scanner", version="1.0"):
    return {
        "tool": {"driver": {"name": name, "version": version, "rules": RULES if rules is None else list(rules)}},
        "results": [result()] if results is None else list(results),
    }


def document(runs=None, version="2.1.0"):
    return {"version": version, "runs": [run()] if runs is None else list(runs)}


def checked(document_value):
    return check_results(check_runs(parse_document(document_value)))


def test_profile_canonical_bytes_and_version():
    front = profile()
    assert front["policy"] == "strict"
    assert front["levels"] == ["none", "note", "warning", "error"]
    assert front["max_results"] == 32 and front["stages"] == list(STAGES)
    assert canonical_sarif({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    parsed = parse_document(document())
    assert parsed["state"] == "document" and parsed["stages"] == ["document"]
    assert parsed["version"] == "2.1.0"
    assert digest_of(document()) == hashlib.sha256(canonical_sarif(document())).hexdigest()
    with pytest.raises(ValueError):
        parse_document(document(version="2.0.0"))
    with pytest.raises(ValueError):
        parse_document({"version": "2.1.0", "runs": []})
    with pytest.raises(ValueError):
        profile("loose")


def test_runs_rules_and_levels():
    runs = check_runs(parse_document(document()))
    assert runs["state"] == "runs" and runs["stages"] == list(STAGES[:3])
    assert runs["rules"] == ["rule.alpha", "rule.beta"]

    with pytest.raises(ValueError):
        check_runs(parse_document(document(runs=[run(rules=[rule(), rule()])])))
    with pytest.raises(ValueError):
        check_runs(parse_document(document(runs=[run(rules=[rule(level="critical")])])))
    with pytest.raises(ValueError):
        check_runs(parse_document(document(runs=[run(name="")])))
    with pytest.raises(ValueError):
        check_runs(parse_document(document(runs=[run(rules=[rule(ident="Rule.Alpha")])])))


def test_results_references_locations_and_fingerprints():
    results = checked(document())
    assert results["state"] == "results" and results["stages"] == list(STAGES[:4])
    assert results["counts"] == {"none": 0, "note": 0, "warning": 1, "error": 0}

    with pytest.raises(ValueError):
        checked(document(runs=[run(results=[result(rule_id="rule.gamma")])]))
    with pytest.raises(ValueError):
        checked(document(runs=[run(results=[result(level="critical")])]))
    for uri in ("../outside.py", "/abs/app.py", "dir\\app.py"):
        with pytest.raises(ValueError):
            checked(document(runs=[run(results=[result(uri=uri)])]))
    with pytest.raises(ValueError):
        checked(document(runs=[run(results=[result(start=20, end=10)])]))
    with pytest.raises(ValueError):
        checked(document(runs=[run(results=[result(text="t" * 513)])]))
    with pytest.raises(ValueError):
        checked(
            document(
                runs=[
                    run(
                        results=[
                            result(partialFingerprints={"primary": FP}),
                            result(rule_id="rule.beta", level="error", partialFingerprints={"primary": FP}),
                        ]
                    )
                ]
            )
        )
    with pytest.raises(ValueError):
        checked(document(runs=[run(results=[result(suppressions=[{"kind": "vendor"}])])]))


def test_fingerprints_suppressions_and_result_order():
    entries = [
        result(rule_id="rule.beta", level="error", uri="src/z.py", partialFingerprints={"primary": FP}),
        result(rule_id="rule.alpha", level="note", uri="src/a.py", suppressions=[{"kind": "external"}]),
    ]
    results = checked(document(runs=[run(results=entries)]))
    assert [item["rule"] for item in results["results"]] == ["rule.alpha", "rule.beta"]
    assert results["results"][0]["suppressions"] == [{"kind": "external"}]
    assert results["results"][1]["fingerprint"] == FP
    assert results["counts"]["error"] == 1 and results["counts"]["note"] == 1

    twice = [
        result(partialFingerprints={"primary": FP}),
        result(rule_id="rule.beta", level="error", partialFingerprints={"primary": FP}),
    ]
    with pytest.raises(ValueError):
        checked(document(runs=[run(results=twice)]))

    with pytest.raises(ValueError):
        checked(document(runs=[run(results=[result(partialFingerprints={"primary": "z" * 32})])]))


def test_policy_gate_baseline_and_suppressions():
    high = [result(rule_id="rule.beta", level="error")]
    doc = document(runs=[run(results=high)])
    strict = run_import(doc, "strict", "warning")
    assert strict["state"] == "rejected" and strict["stage"] == "policy"

    relaxed = run_import(doc, "relaxed", "warning")
    assert relaxed["state"] == "imported" and relaxed["stages"] == list(STAGES)
    assert relaxed["offenders"] == [
        {"rule": "rule.beta", "level": "error", "uri": "src/app.py", "line": 10}
    ]
    assert relaxed["rules"] == ["rule.alpha", "rule.beta"]
    assert relaxed["runs"] == 1

    at_gate = document(runs=[run(results=[result(level="warning")])])
    assert run_import(at_gate, "strict", "warning")["state"] == "imported"
    assert run_import(at_gate, "strict", "note")["stage"] == "policy"

    suppressed = document(
        runs=[run(results=[result(rule_id="rule.beta", level="error", suppressions=[{"kind": "inSource"}])])]
    )
    assert run_import(suppressed, "strict", "warning")["state"] == "imported"
    assert run_import(suppressed, "strict", "warning")["offenders"] == []

    known = document(
        runs=[run(results=[result(rule_id="rule.beta", level="error", partialFingerprints={"primary": FP})])]
    )
    assert run_import(known, "relaxed", "warning", (FP,))["offenders"] == []
    assert run_import(known, "strict", "warning", (FP,))["stage"] == "policy"

    judged = judge_policy(checked(at_gate), "relaxed", "error")
    assert judged["gate"] == "error" and judged["offenders"] == []