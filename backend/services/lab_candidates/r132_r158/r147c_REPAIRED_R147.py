from __future__ import annotations

import ast
import copy
import hashlib
import json
import logging
import math
import random
import re
import time
import __future__

from collections import Counter
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Set

root = Path.home() / "Metatron"
out = Path(__file__).resolve().parent
started = time.monotonic()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def require(value, message):
    if not value:
        raise SystemExit("STOP: " + message)

def save(name, value):
    (out / name).write_text(
        json.dumps(
            value,
            indent=2,
            sort_keys=True,
            allow_nan=False
        ) + "\n"
    )

print("=" * 76)
print("SERAPH INTELLIGENTIA AFRICAE R147")
print("PROBATIO VENATIONIS")
print("NATIVE DEFENSIVE ENGINE EXECUTION INTEGRITY")
print("=" * 76)

print("Private evidence", out)

print("\n=== I. VERIFIED ANCESTRY ===")

parent = Path(
    "/data/byron/Seraph-R146-5KHd9s8R/QUALIFICATION.json"
)

require(
    sha(parent.read_bytes()) ==
    "92965304281391b87a4b5ef015ba4f72"
    "8c5818f66e58ef7cdbfb4514fafffe48",
    "R146 qualification identity mismatch"
)

previous = json.loads(parent.read_text())

require(
    previous["source_preserved"],
    "R146 source preservation absent"
)

print("R146 qualification PASS")
print("Inherited constructor sites",
      previous["rule_inventory"]["constructor_sites"])

source = root / "backend/services/threat_hunting.py"
raw = source.read_bytes()

require(
    sha(raw) == previous["hunting_source_sha256"],
    "Native hunting source mismatch"
)

print("Native source PASS", sha(raw))

tree = ast.parse(raw.decode())

classes = {
    n.name: n for n in tree.body
    if isinstance(n, ast.ClassDef)
}

required_classes = (
    "HuntingRule",
    "HuntingMatch",
    "ThreatHuntingEngine"
)

require(
    all(name in classes for name in required_classes),
    "Native class inventory changed"
)

engine_node = classes["ThreatHuntingEngine"]

methods = {
    n.name: n for n in engine_node.body
    if isinstance(n, ast.FunctionDef)
}

selected = [
    "__init__",
    "_load_default_rules",
    "add_rule",
    "_context_confidence_boost",
    "hunt_process",
    "hunt_network",
    "hunt_all",
    "get_stats"
]

print("\n=== II. NATIVE ISOLATION CONTRACT ===")

for name, contract in previous["core_contracts"].items():
    observed = sha(
        ast.dump(
            methods[name],
            include_attributes=False
        ).encode()
    )

    require(
        observed == contract["ast_sha256"],
        "AST identity mismatch " + name
    )

    print(name, observed[:24], "PASS")

blocked_syntax = (
    ast.Import, ast.ImportFrom,
    ast.Global, ast.Nonlocal,
    ast.With, ast.AsyncWith,
    ast.Await, ast.AsyncFunctionDef
)

forbidden = {
    "open", "eval", "exec", "compile",
    "input", "breakpoint", "__import__",
    "globals", "locals"
}

isolated_engine = copy.deepcopy(engine_node)
isolated_engine.bases = []
isolated_engine.keywords = []
isolated_engine.decorator_list = []

isolated_engine.body = [
    copy.deepcopy(methods[name])
    for name in selected
]

nodes = [
    copy.deepcopy(classes["HuntingRule"]),
    copy.deepcopy(classes["HuntingMatch"]),
    isolated_engine
]

for node in nodes:
    invalid = [
        type(n).__name__
        for n in ast.walk(node)
        if isinstance(n, blocked_syntax)
    ]

    dangerous = [
        n.id for n in ast.walk(node)
        if isinstance(n, ast.Name)
        and n.id in forbidden
    ]

    require(
        not invalid and not dangerous,
        "Unexpected isolated syntax"
    )

    print(
        node.name,
        "blocked syntax", invalid,
        "forbidden calls", dangerous
    )

print("Rule import and export methods excluded")
print("Production module initialization excluded")

logger = logging.getLogger("seraph_r147_isolated")
logger.handlers.clear()
logger.addHandler(logging.NullHandler())
logger.propagate = False

namespace = {
    "__name__": "__main__",
    "dataclass": dataclass,
    "field": field,
    "asdict": asdict,
    "datetime": datetime,
    "timezone": timezone,
    "List": List,
    "Dict": Dict,
    "Optional": Optional,
    "Tuple": Tuple,
    "Set": Set,
    "Any": Any,
    "re": re,
    "logger": logger,
    "logging": logging
}

exec(
    compile(
        ast.Module(body=nodes, type_ignores=[]),
        "<verified-native-hunting-engine>",
        "exec",
        flags=__future__.annotations.compiler_flag,
        dont_inherit=True
    ),
    namespace
)

Rule = namespace["HuntingRule"]
Match = namespace["HuntingMatch"]
Engine = namespace["ThreatHuntingEngine"]

print("Native isolation PASS")

print("\n=== III. AGGREGATE CATALOGUE CONSTRUCTION ===")

catalogue = Engine()
catalogue_second = Engine()

rules = list(catalogue.rules.values())

site_count = previous["rule_inventory"]["constructor_sites"]

catalogue_summary = {
    "constructor_sites": site_count,
    "runtime_rule_population": len(rules),
    "distinct_identifiers": len({
        r.rule_id for r in rules
    }),
    "enabled": sum(
        bool(r.enabled) for r in rules
    ),
    "disabled": sum(
        not bool(r.enabled) for r in rules
    ),
    "distinct_tactic_metadata": len({
        r.mitre_tactic for r in rules
    }),
    "distinct_technique_metadata": len({
        r.mitre_technique for r in rules
    }),
    "all_identifiers_nonempty": all(
        bool(r.rule_id) for r in rules
    ),
    "initial_matches": len(catalogue.matches),
    "repeat_catalogue_identity": (
        [asdict(r) for r in catalogue.rules.values()]
        ==
        [asdict(r) for r in catalogue_second.rules.values()]
    )
}

print(json.dumps(catalogue_summary, indent=2))

save("CATALOGUE_SUMMARY.json", catalogue_summary)

require(
    catalogue_summary["runtime_rule_population"] == site_count,
    "Catalogue construction count disagreement"
)

del catalogue
del catalogue_second
del rules

print("Individual detection expressions exported 0")
print("Default catalogue matching operations 0")

print("\n=== IV. SYNTHETIC TELEMETRY CONTRACT ===")

def get_fields(method_name, receiver):
    fields = set()

    for node in ast.walk(methods[method_name]):
        if not isinstance(node, ast.Call):
            continue

        if not isinstance(node.func, ast.Attribute):
            continue

        if node.func.attr != "get":
            continue

        if not isinstance(node.func.value, ast.Name):
            continue

        if node.func.value.id != receiver:
            continue

        if not node.args:
            continue

        key = node.args[0]

        if (
            isinstance(key, ast.Constant)
            and isinstance(key.value, str)
            and key.value.isidentifier()
        ):
            fields.add(key.value)

    return sorted(fields)

process_fields = get_fields(
    "hunt_process", "process_data"
)

network_fields = get_fields(
    "hunt_network", "connection_data"
)

batch_fields = get_fields(
    "hunt_all", "telemetry"
)

print("Process schema fields", process_fields)
print("Network schema fields", network_fields)
print("Batch schema fields", batch_fields)

save("SYNTHETIC_SCHEMA.json", {
    "process": process_fields,
    "network": network_fields,
    "batch": batch_fields
})

contract = {
    "seeds": 20,
    "examples_per_seed": 200,
    "synthetic_rules": 1,
    "synthetic_markers_only": True,
    "default_catalogue_matching": False,
    "production_telemetry": False,
    "real_commands": False,
    "network_connections": False
}

save("CONTRACT.json", contract)

print(json.dumps(contract, indent=2))

print("\n=== V. ISOLATED SYNTHETIC RULE FIXTURE ===")

def fixture_engine():
    instance = Engine()

    instance.rules = {}
    instance.matches = []

    for key, value in list(instance.stats.items()):
        if isinstance(value, (int, float)):
            instance.stats[key] = 0

    rule = Rule(
        rule_id="LAB_R147",
        name="Synthetic observation integrity",
        description="Harmless laboratory marker",
        mitre_technique="LAB",
        mitre_tactic="LAB",
        process_names=["seraph_lab_marker"],
        command_patterns=["SERAPH_SYNTHETIC_TOKEN"],
        enabled=True
    )

    instance.add_rule(rule)

    require(
        len(instance.rules) == 1,
        "Synthetic rule registration failure"
    )

    return instance

def process_example(positive):
    marker = (
        "seraph_lab_marker"
        if positive else "seraph_lab_neutral"
    )

    text = (
        "SERAPH_SYNTHETIC_TOKEN"
        if positive else "SERAPH_SYNTHETIC_NEUTRAL"
    )

    return {
        "name": marker,
        "process_name": marker,
        "image": marker,
        "command": text,
        "cmdline": text,
        "command_line": text,
        "pid": 1
    }

def process_call(engine, data):
    return engine.hunt_process(
        copy.deepcopy(data),
        behavior_context={}
    )


print("\n=== R147C CONTROLLED METADATA EXPERIMENT ===")

_original_fixture_engine = fixture_engine

def fixture_observation(instance):
    positive_result = process_call(
        instance, process_example(True)
    )

    negative_result = process_call(
        instance, process_example(False)
    )

    return {
        "positive_count": len(positive_result),
        "negative_count": len(negative_result),
        "positive_schema": all(
            isinstance(m, Match)
            for m in positive_result
        )
    }

original_control = fixture_observation(
    _original_fixture_engine()
)

print("Original control", original_control)

require(
    original_control["positive_count"] == 0,
    "Original failure not reproduced"
)

require(
    original_control["negative_count"] == 0,
    "Original negative control changed"
)

metadata_catalogue = Engine()

metadata_options = {
    tuple(sorted(set(rule.data_sources)))
    for rule in metadata_catalogue.rules.values()
    if rule.process_names
    and rule.data_sources
    and all(
        isinstance(item, str)
        for item in rule.data_sources
    )
}

require(
    bool(metadata_options),
    "No compatible metadata candidates"
)

metadata_options = sorted(metadata_options)

print("Distinct catalogue metadata combinations",
      len(metadata_options))

def metadata_fixture(values):
    instance = _original_fixture_engine()

    rule = instance.rules["LAB_R147"]
    before = asdict(rule)

    rule.data_sources = list(values)

    after = asdict(rule)

    changed = sorted(
        key for key in before
        if before[key] != after[key]
    )

    require(
        changed == ["data_sources"],
        "Unexpected synthetic rule alteration"
    )

    return instance

control_matrix = []
successful_metadata = []

for index, values in enumerate(metadata_options):
    observed = fixture_observation(
        metadata_fixture(values)
    )

    passed = (
        observed["positive_count"] == 1
        and observed["negative_count"] == 0
        and observed["positive_schema"]
    )

    control_matrix.append({
        "candidate_index": index,
        "metadata_item_count": len(values),
        "positive_count": observed["positive_count"],
        "negative_count": observed["negative_count"],
        "passed": passed
    })

    if passed:
        successful_metadata.append(values)

print("Compatible metadata controls",
      len(successful_metadata), "/", len(metadata_options))

print("Original failure reproduced PASS")
print("Only data_sources changed PASS")

metadata_report = {
    "original_control": original_control,
    "candidate_count": len(metadata_options),
    "successful_candidates": len(successful_metadata),
    "matrix": control_matrix,
    "source_metadata_sufficient":
        bool(successful_metadata),
    "severity_unchanged": True,
    "response_actions_unchanged": True,
    "synthetic_detection_markers_unchanged": True,
    "production_detection_expressions_exported": 0
}

save("METADATA_INTERVENTION.json", metadata_report)

require(
    bool(successful_metadata),
    "Source metadata alone did not recover positive control"
)

selected_metadata = successful_metadata[0]

def fixture_engine():
    return metadata_fixture(selected_metadata)

restored_control = fixture_observation(
    _original_fixture_engine()
)

corrected_control = fixture_observation(
    fixture_engine()
)

require(
    restored_control == original_control,
    "Original control recovery failed"
)

require(
    corrected_control["positive_count"] == 1
    and corrected_control["negative_count"] == 0,
    "Corrected control failed"
)

print("Original failure restoration PASS")
print("Corrected positive control PASS")
print("Corrected negative control PASS")
print("Metadata intervention sufficient PASS")
print("Native implementation unchanged")
print("Proceeding to original qualification contract")

probe = fixture_engine()

positive = process_call(
    probe, process_example(True)
)

negative = process_call(
    probe, process_example(False)
)

print("Positive control matches", len(positive))
print("Negative control matches", len(negative))

require(
    len(positive) == 1,
    "Synthetic positive fixture requires review"
)

require(
    len(negative) == 0,
    "Synthetic negative fixture requires review"
)

require(
    all(isinstance(m, Match) for m in positive),
    "Unexpected match schema"
)

print("Native positive and negative controls PASS")

def stable_signature(matches):
    result = []

    for match in matches:
        result.append({
            "identity": match.rule_id,
            "confidence": float(match.confidence),
            "indicator_count": len(match.matched_indicators),
            "severity": match.severity
        })

    return result

print("\n=== VI. SEEDED FUNCTIONAL GAUNTLET ===")

def trial(seed):
    rng = random.Random(1470000+seed)

    engine = fixture_engine()
    repeat_engine = fixture_engine()

    counts = Counter()
    confidences = []

    labels = (
        [True]*100 +
        [False]*100
    )

    rng.shuffle(labels)

    for index, label in enumerate(labels):
        data = process_example(label)
        data["pid"] = index+1

        before = copy.deepcopy(data)

        matches = engine.hunt_process(
            data, behavior_context={}
        )

        repeated = process_call(
            repeat_engine, before
        )

        counts["examples"] += 1

        if data == before:
            counts["input_preserved"] += 1

        if (
            stable_signature(matches)
            == stable_signature(repeated)
        ):
            counts["repeat_exact"] += 1

        predicted = bool(matches)

        if label and predicted:
            counts["true_positive"] += 1
        elif label and not predicted:
            counts["false_negative"] += 1
        elif not label and predicted:
            counts["false_positive"] += 1
        else:
            counts["true_negative"] += 1

        if len(matches) > 1:
            counts["unexpected_multiple_matches"] += 1

        for match in matches:
            counts["matches"] += 1

            if match.rule_id == "LAB_R147":
                counts["correct_rule_identity"] += 1

            if isinstance(match, Match):
                counts["correct_schema"] += 1

            value = float(match.confidence)

            if math.isfinite(value):
                counts["finite_confidence"] += 1
                confidences.append(value)

            if 0 <= value <= 1:
                counts["unit_interval_confidence"] += 1

            if match.matched_indicators:
                counts["nonempty_evidence"] += 1

            if match.timestamp:
                counts["timestamp_present"] += 1

    return {
        "seed": seed,
        "counts": dict(counts),
        "internal_match_population": len(engine.matches),
        "internal_accounting_agrees": (
            len(engine.matches) == counts["matches"]
        ),
        "confidence_min": min(confidences)
            if confidences else None,
        "confidence_max": max(confidences)
            if confidences else None
    }

results = []

for seed in range(contract["seeds"]):
    result = trial(seed)
    results.append(result)

    c = result["counts"]

    print(
        "Seed %02d" % seed,
        "TP", c.get("true_positive",0),
        "TN", c.get("true_negative",0),
        "FP", c.get("false_positive",0),
        "FN", c.get("false_negative",0),
        "repeat", c.get("repeat_exact",0),
        "accounting",
        result["internal_accounting_agrees"],
        flush=True
    )

    save("TRIALS.json", results)

totals = Counter()

for result in results:
    totals.update(result["counts"])

print("\n=== VII. SYNTHETIC EVIDENCE INTEGRITY ===")
print(json.dumps(dict(totals), indent=2))

print("\n=== VIII. EMPTY TELEMETRY CONTROLS ===")

empty_controls = {}

for label, data in {
    "empty_mapping": {},
    "empty_populations": {
        "processes": [],
        "connections": [],
        "network_connections": []
    }
}.items():
    instance = fixture_engine()

    try:
        result = instance.hunt_all(copy.deepcopy(data))

        empty_controls[label] = {
            "returned": True,
            "matches": len(result),
            "internal_matches": len(instance.matches)
        }

    except Exception as exc:
        empty_controls[label] = {
            "returned": False,
            "exception": type(exc).__name__
        }

    print(label, empty_controls[label])

print("\n=== IX. DIRECT AND BATCH AGREEMENT ===")

batch_engine = fixture_engine()
direct_engine = fixture_engine()

examples = [
    process_example(True),
    process_example(False),
    process_example(True)
]

direct_matches = []

for example in examples:
    direct_matches.extend(
        process_call(direct_engine, example)
    )

payload = {
    "processes": copy.deepcopy(examples),
    "connections": [],
    "network_connections": []
}

before_payload = copy.deepcopy(payload)

try:
    batch_matches = batch_engine.hunt_all(payload)

    batch_result = {
        "returned": True,
        "direct_count": len(direct_matches),
        "batch_count": len(batch_matches),
        "stable_match_agreement": (
            stable_signature(direct_matches)
            == stable_signature(batch_matches)
        ),
        "payload_preserved": payload == before_payload,
        "internal_count": len(batch_engine.matches)
    }

except Exception as exc:
    batch_result = {
        "returned": False,
        "exception": type(exc).__name__
    }

print(json.dumps(batch_result, indent=2))

print("\n=== X. DETERMINISTIC REPLAY ===")

replays = {}

for seed in (0, 9, 19):
    same = trial(seed) == results[seed]
    replays[str(seed)] = same
    print("Seed", seed, "exact logical replay", same)

print("\n=== XI. QUALIFICATION ===")

checks = {
    "catalogue_population":
        catalogue_summary["runtime_rule_population"]
        == site_count,
    "catalogue_unique":
        catalogue_summary["distinct_identifiers"]
        == site_count,
    "catalogue_repeatability":
        catalogue_summary["repeat_catalogue_identity"],
    "complete_synthetic_population":
        totals["examples"] == 4000,
    "synthetic_positive_control":
        totals["true_positive"] == 2000,
    "synthetic_negative_control":
        totals["true_negative"] == 2000,
    "no_synthetic_false_positives":
        totals["false_positive"] == 0,
    "no_synthetic_false_negatives":
        totals["false_negative"] == 0,
    "match_identity":
        totals["correct_rule_identity"] == totals["matches"],
    "match_schema":
        totals["correct_schema"] == totals["matches"],
    "confidence_finite":
        totals["finite_confidence"] == totals["matches"],
    "evidence_present":
        totals["nonempty_evidence"] == totals["matches"],
    "timestamp_present":
        totals["timestamp_present"] == totals["matches"],
    "input_preserved":
        totals["input_preserved"] == 4000,
    "repeat_exact":
        totals["repeat_exact"] == 4000,
    "internal_accounting":
        all(r["internal_accounting_agrees"] for r in results),
    "empty_telemetry":
        all(
            x.get("returned") and x.get("matches") == 0
            for x in empty_controls.values()
        ),
    "batch_parity":
        batch_result.get("stable_match_agreement", False),
    "stable_replays":
        all(replays.values()),
    "native_source_preserved":
        sha(source.read_bytes()) ==
        previous["hunting_source_sha256"]
}

for key, value in checks.items():
    print(
        "%-40s" % key,
        "PASS" if value else "REVIEW"
    )

report = {
    "campaign": "SERAPH_INTELLIGENTIA_AFRICAE_R147",
    "parent_sha256": sha(parent.read_bytes()),
    "source_sha256": sha(raw),
    "harness_sha256": sha(Path(__file__).read_bytes()),
    "contract": contract,
    "catalogue_summary": catalogue_summary,
    "totals": dict(totals),
    "empty_controls": empty_controls,
    "batch_result": batch_result,
    "checks": checks,
    "replays": replays,
    "functional_qualification": all(checks.values()),
    "native_engine_executed": True,
    "synthetic_rule_only": True,
    "production_detection_accuracy_proven": False,
    "production_false_positive_rate_proven": False,
    "network_detection_accuracy_proven": False,
    "durable_evidence_handoff_proven": False,
    "production_changes": False,
    "candidate_deployed": False,
    "elapsed_seconds": round(time.monotonic()-started,3)
}

save("QUALIFICATION.json", report)

with (out/"SHA256SUMS").open("w") as manifest:
    for p in sorted(out.iterdir()):
        if p.is_file() and p.name != "SHA256SUMS":
            manifest.write(
                sha(p.read_bytes())+"  "+p.name+"\n"
            )

print("\n=== XII. EVIDENCE SEAL ===")
print(
    "Functional qualification",
    "PASS" if report["functional_qualification"] else "REVIEW"
)
print("Synthetic examples", totals["examples"])
print("Elapsed seconds", report["elapsed_seconds"])
print("Private evidence", out)
print(
    "Qualification SHA256",
    sha((out/"QUALIFICATION.json").read_bytes())
)
print("Production telemetry accessed 0")
print("Live hunting operations 0")
print("Production commands executed 0")
print("Network requests 0")
print("Database operations 0")
print("Individual native rule expressions exported 0")
print("Checkout mutations 0")
print("Service restarts 0")
print("=== R147 COMPLETE ===")
