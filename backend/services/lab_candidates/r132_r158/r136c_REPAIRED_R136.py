import ast
import copy
import hashlib
import json
import math
import random
import shutil
import statistics
import tempfile
import time
import typing
from pathlib import Path

print("=" * 76)
print("SERAPH INTELLIGENTIA AFRICAE R136")
print("SELECTIVE PREDICTION AND MATCHED-COVERAGE QUALIFICATION")
print("=" * 76)

home = Path.home()

r134 = Path("/data/byron/Seraph-R134-o5zuua_n")
r135 = Path("/data/byron/Seraph-R135-21fupdf0")

h134 = "19f6487fbc0584e85b352d310d054b7a740fab3df35cd0291c81c4a54285df18"
h135 = "80a91569c46d4f0e6dc1888ad957807034bf7cb1945ccb3bc8f5dcb9884c94fb"

trainer_hash = "c1c9019bf17dc1769a83d7922a04349e50de7699ce297c136619368e551a1887"
calibration_hash = "372ca203b6d60c2a24b5a7b30255cbedb0f61c499646e1b652af1aa2c427bfb5"

def sha(b):
    return hashlib.sha256(b).hexdigest()

def require(test, message):
    if not test:
        raise SystemExit("STOP: " + message)

def verified(path, expected):
    data = path.read_bytes()
    require(
        sha(data) == expected,
        "Identity mismatch " + str(path)
    )
    return data

p134 = json.loads(verified(
    r134 / "QUALIFICATION.json", h134
))

p135 = json.loads(verified(
    r135 / "QUALIFICATION.json", h135
))

trainer_raw = verified(
    r134 / "NEURAL_TRAINING_CANDIDATE.py",
    trainer_hash
)

calibration_raw = verified(
    r135 / "NEURAL_CALIBRATION_CANDIDATE.py",
    calibration_hash
)

require(all(p134["validity"].values()), "R134 validity")
require(all(p134["performance"].values()), "R134 learning")
require(all(p135["checks"].values()), "R135 validity")

require(
    p135["parent_sha256"] == h134,
    "R134 to R135 custody"
)

print("R134 learning PASS")
print("R135 calibration evidence PASS")
print("Training candidate PASS")
print("Calibration candidate PASS")

source = Path("backend/ml_threat_prediction.py")
raw = source.read_bytes()
digest = sha(raw)

require(
    digest == p134["source_sha256"]
    == p135["source_sha256"],
    "Native source identity"
)

print("Native ML identity PASS", digest)

require(
    shutil.disk_usage("/data").free > 128 * 2**20,
    "Evidence storage insufficient"
)

out = Path(tempfile.mkdtemp(
    prefix="Seraph-R136-",
    dir="/data/byron"
))

print("Private evidence", out)

record = {
    "campaign": "SERAPH-R136",
    "parent_sha256": h135,
    "training_parent_sha256": h134,
    "source_sha256": digest,
    "trainer_sha256": trainer_hash,
    "calibration_sha256": calibration_hash,
    "execution_authority": "NONE",
    "synthetic_data": True,
    "candidate_deployed": False,
    "trials": []
}

tree = ast.parse(raw)

node = next(
    n for n in tree.body
    if isinstance(n, ast.ClassDef)
    and n.name == "SimpleNeuralNetwork"
)

require(
    sha(ast.dump(node).encode())
    == p134["neural_ast_sha256"],
    "Native neural AST"
)

native_rng = random.Random(0)

env = {
    "__name__": "seraph_selective_lab",
    "__builtins__": {
        "__build_class__": __build_class__,
        "object": object,
        "int": int,
        "float": float,
        "str": str,
        "bool": bool,
        "list": list,
        "dict": dict,
        "tuple": tuple,
        "range": range,
        "len": len,
        "max": max,
        "min": min,
        "sum": sum
    },
    "random": native_rng,
    "math": math,
    "List": typing.List,
    "Tuple": typing.Tuple,
    "Dict": typing.Dict,
    "Any": typing.Any
}

module = ast.Module(
    body=[copy.deepcopy(node)],
    type_ignores=[]
)

ast.fix_missing_locations(module)

exec(
    compile(module, "<native-neural>", "exec"),
    env
)

Neural = env["SimpleNeuralNetwork"]

trainer = {}
calibration = {}

exec(
    compile(trainer_raw, "<verified-trainer>", "exec"),
    trainer
)

exec(
    compile(calibration_raw, "<verified-calibration>", "exec"),
    calibration
)

fit = trainer["fit"]
calibrate = calibration["calibrate"]

print("\n=== I. FROZEN SCIENTIFIC CONTRACT ===")

CENTRES = [
    [-2, -2, 0, 0, 0, 0],
    [2, -2, 0, 0, 0, 0],
    [-2, 2, 0, 0, 0, 0],
    [2, 2, 0, 0, 0, 0],
    [0, 0, 2.8, 0, 0, 0]
]

SCENARIOS = {
    "clean": (0.65, 0.0),
    "mild_overlap": (1.0, 0.0),
    "moderate_overlap": (1.6, 0.0),
    "severe_overlap": (2.2, 0.0),
    "mild_shift": (0.65, 0.75),
    "strong_shift": (0.65, 1.5),
    "combined_shift": (1.6, 1.5)
}

METHODS = [
    "original",
    "calibrated",
    "entropy",
    "margin",
    "random"
]

COVERAGES = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]
SEEDS = 12
TEST_PER_CLASS = 100

record["contract"] = {
    "seeds": SEEDS,
    "scenarios": SCENARIOS,
    "methods": METHODS,
    "coverage_percent": COVERAGES,
    "training_population_reused": True,
    "r135_temperatures_frozen": True,
    "r135_test_population_reused": False,
    "fresh_test_seed_base": 1600000,
    "ranking_labels_available": False,
    "primary_metric": "area_under_risk_coverage_curve",
    "lower_is_better": True,
    "primary_population": "pooled",
    "primary_comparison": "calibrated versus original"
}

print(json.dumps(record["contract"], indent=2))

def r136_synthetic_population_generator(seed, per_class, sigma, shift=0.0):
    rng = random.Random(seed)

    return [
        (
            [
                rng.gauss(
                    mu + (shift if i < 2 else 0),
                    sigma
                )
                for i, mu in enumerate(centre)
            ],
            label
        )
        for label, centre in enumerate(CENTRES)
        for _ in range(per_class)
    ]

def model_checkpoint(model):
    return sha(json.dumps(
        {
            key: copy.deepcopy(getattr(model, key))
            for key in ("w1", "b1", "w2", "b2")
        },
        sort_keys=True,
        allow_nan=False
    ).encode())

def winner(probabilities):
    return max(
        range(len(probabilities)),
        key=probabilities.__getitem__
    )

def ranking_features(probabilities, temperature, rng):
    calibrated = calibrate(probabilities, temperature)
    ordered = sorted(probabilities, reverse=True)

    entropy = -sum(
        p * math.log(max(p, 1e-300))
        for p in probabilities
    )

    return {
        "original": max(probabilities),
        "calibrated": max(calibrated),
        "entropy": -entropy,
        "margin": ordered[0] - ordered[1],
        "random": rng.random()
    }

def evaluate_population(samples):
    n = len(samples)
    results = {}
    rankings = {}

    for method in METHODS:
        order = sorted(
            range(n),
            key=lambda i: (
                -samples[i]["scores"][method],
                samples[i]["tie"]
            )
        )

        rankings[method] = order

        errors = 0
        cumulative_risk = 0.0
        curve = {}

        checkpoints = {
            int(n * c / 100): str(c)
            for c in COVERAGES
        }

        for rank, idx in enumerate(order, 1):
            errors += samples[idx]["error"]
            risk = errors / rank
            cumulative_risk += risk

            if rank in checkpoints:
                curve[checkpoints[rank]] = {
                    "accepted": rank,
                    "errors": errors,
                    "risk": risk
                }

        results[method] = {
            "aurc": cumulative_risk / n,
            "curve": curve
        }

    agreement = {}

    for method in METHODS:
        if method == "original":
            continue

        pairs = {}

        for c in COVERAGES:
            k = int(n * c / 100)

            first = set(rankings["original"][:k])
            second = set(rankings[method][:k])

            pairs[str(c)] = {
                "common": len(first & second),
                "different": len(first - second),
                "overlap_fraction": len(first & second) / k
            }

        agreement[method] = pairs

    totals = {
        m: results[m]["curve"]["100"]["errors"]
        for m in METHODS
    }

    return {
        "population": n,
        "methods": results,
        "agreement": agreement,
        "total_errors_equal": len(set(totals.values())) == 1
    }

def trial(seed):
    native_rng.seed(50000 + seed)

    model = Neural(6, 24, 5)

    fit(
        model,
        r136_synthetic_population_generator(10000 + seed, 60, 0.65),
        epochs=15,
        batch_size=20,
        learning_rate=0.08,
        seed=60000 + seed
    )

    checkpoint = model_checkpoint(model)

    require(
        checkpoint == p134["trials"][seed]["checkpoint_sha256"],
        "R134 checkpoint identity seed " + str(seed)
    )

    temperature = p135["trials"][seed]["temperature"]

    result = {
        "seed": seed,
        "temperature": temperature,
        "checkpoint_verified": True,
        "scenarios": {},
        "label_changes": 0,
        "invalid_probabilities": 0
    }

    pooled = []

    for i, (scenario, config) in enumerate(SCENARIOS.items()):
        sigma, shift = config

        dataset = r136_synthetic_population_generator(
            1600000 + seed * 100 + i,
            TEST_PER_CLASS,
            sigma,
            shift
        )

        rng = random.Random(1700000 + seed * 100 + i)

        samples = []

        for x, truth in dataset:
            probabilities = model.forward(x)
            adjusted = calibrate(probabilities, temperature)

            result["label_changes"] += int(
                winner(probabilities) != winner(adjusted)
            )

            result["invalid_probabilities"] += int(
                not all(
                    math.isfinite(p) and 0 <= p <= 1
                    for p in probabilities + adjusted
                )
                or abs(sum(probabilities)-1) > 1e-6
                or abs(sum(adjusted)-1) > 1e-6
            )

            sample = {
                "scores": ranking_features(
                    probabilities, temperature, rng
                ),
                "tie": rng.random(),
                "error": int(winner(probabilities) != truth)
            }

            samples.append(sample)

        result["scenarios"][scenario] = evaluate_population(samples)
        pooled.extend(samples)

    result["scenarios"]["pooled"] = evaluate_population(pooled)

    result["weights_preserved"] = (
        checkpoint == model_checkpoint(model)
    )

    return result

print("\n=== II. TWELVE-SEED MATCHED-COVERAGE MATRIX ===")

start = time.monotonic()

for seed in range(SEEDS):
    row = trial(seed)
    record["trials"].append(row)

    pooled = row["scenarios"]["pooled"]["methods"]

    print(
        f"Seed {seed:02}",
        "AURC",
        " ".join(
            f"{m}={pooled[m]['aurc']:.5f}"
            for m in METHODS
        ),
        flush=True
    )

rows = record["trials"]

print("\n=== III. AREA UNDER RISK-COVERAGE CURVE ===")
print("Lower values indicate better selective ranking")

summary = {}

for scenario in list(SCENARIOS) + ["pooled"]:
    result = {}

    for method in METHODS:
        values = [
            r["scenarios"][scenario]["methods"][method]["aurc"]
            for r in rows
        ]

        baseline = [
            r["scenarios"][scenario]["methods"]["original"]["aurc"]
            for r in rows
        ]

        result[method] = {
            "mean_aurc": round(statistics.mean(values), 8),
            "sd": round(statistics.stdev(values), 8),
            "wins_vs_original": sum(
                v < b for v, b in zip(values, baseline)
            ),
            "losses_vs_original": sum(
                v > b for v, b in zip(values, baseline)
            ),
            "mean_paired_change": round(
                statistics.mean(
                    v-b for v,b in zip(values, baseline)
                ), 8
            )
        }

    summary[scenario] = result

    print("\n", scenario.upper())

    for method in METHODS:
        item = result[method]

        print(
            f"{method:14}",
            f"AURC {item['mean_aurc']:.7f}",
            "wins", item["wins_vs_original"],
            "losses", item["losses_vs_original"]
        )

record["summary"] = summary

print("\n=== IV. POOLED MATCHED-COVERAGE ERROR RATES ===")

coverage_table = {}

print(
    f"{'Coverage':10}",
    " ".join(f"{m:>13}" for m in METHODS)
)

for c in COVERAGES:
    coverage_table[str(c)] = {}

    for method in METHODS:
        population = [
            r["scenarios"]["pooled"]["methods"][method]
            ["curve"][str(c)]
            for r in rows
        ]

        accepted = sum(x["accepted"] for x in population)
        errors = sum(x["errors"] for x in population)

        coverage_table[str(c)][method] = {
            "accepted": accepted,
            "errors": errors,
            "error_rate": errors / accepted
        }

    print(
        f"{c:8}%",
        " ".join(
            f"{100*coverage_table[str(c)][m]['error_rate']:12.4f}%"
            for m in METHODS
        )
    )

record["coverage_table"] = coverage_table

print("\n=== V. ABSOLUTE ERRORS AT IDENTICAL COVERAGE ===")

for c in (10, 30, 50, 70, 90, 100):
    data = coverage_table[str(c)]

    print(
        "Coverage", str(c) + "%",
        "accepted", data["original"]["accepted"],
        {
            m: data[m]["errors"] for m in METHODS
        }
    )

print("\n=== VI. RANKING AGREEMENT ===")

agreement = {}

for method in METHODS:
    if method == "original":
        continue

    agreement[method] = {}

    for c in (10, 30, 50, 70, 90):
        values = [
            r["scenarios"]["pooled"]["agreement"]
            [method][str(c)]["overlap_fraction"]
            for r in rows
        ]

        agreement[method][str(c)] = round(
            statistics.mean(values), 7
        )

    print(method, agreement[method])

record["ranking_agreement"] = agreement

print("\n=== VII. PAIRED BOOTSTRAP UNCERTAINTY ===")

bootstrap = {}
bootstrap_rng = random.Random(1800000)

for method in METHODS:
    if method == "original":
        continue

    differences = [
        (
            r["scenarios"]["pooled"]["methods"][method]["aurc"]
            - r["scenarios"]["pooled"]["methods"]["original"]["aurc"]
        )
        for r in rows
    ]

    resampled = sorted(
        statistics.mean(
            bootstrap_rng.choice(differences)
            for _ in differences
        )
        for _ in range(5000)
    )

    bootstrap[method] = {
        "mean_difference": statistics.mean(differences),
        "ci95_lower": resampled[124],
        "ci95_upper": resampled[4874],
        "independent_units": len(differences),
        "bootstrap_repetitions": 5000
    }

    print(method, bootstrap[method])

record["bootstrap"] = bootstrap

print("\nNegative differences favour the alternative ranking")

print("\n=== VIII. DETERMINISTIC REPLAY ===")

stable = 0

for seed in (0, 5, 11):
    repeated = trial(seed)
    same = repeated == rows[seed]
    stable += int(same)

    print("Seed", seed, "exact replay", same)

print("\n=== IX. EXPERIMENT VALIDITY ===")

checks = {
    "complete_seed_population": len(rows) == SEEDS,
    "checkpoint_identity": all(
        r["checkpoint_verified"] for r in rows
    ),
    "weights_preserved": all(
        r["weights_preserved"] for r in rows
    ),
    "labels_preserved": all(
        r["label_changes"] == 0 for r in rows
    ),
    "valid_probabilities": all(
        r["invalid_probabilities"] == 0 for r in rows
    ),
    "matched_acceptance_budgets": all(
        len({
            coverage_table[str(c)][m]["accepted"]
            for m in METHODS
        }) == 1
        for c in COVERAGES
    ),
    "full_coverage_agreement": all(
        s["total_errors_equal"]
        for r in rows
        for s in r["scenarios"].values()
    ),
    "stable_replays": stable == 3,
    "native_source_unchanged": sha(source.read_bytes()) == digest
}

for key, value in checks.items():
    print(f"{key:40}", "PASS" if value else "REVIEW")

record["checks"] = checks

print("\n=== X. SELECTIVE INTELLIGENCE ADJUDICATION ===")

ranking = sorted(
    METHODS,
    key=lambda m: summary["pooled"][m]["mean_aurc"]
)

for position, model in enumerate(ranking, 1):
    print(
        position,
        model,
        summary["pooled"][model]["mean_aurc"]
    )

record["observed_ranking"] = ranking
record["elapsed_seconds"] = round(time.monotonic()-start, 3)

record["limitations"] = [
    "Synthetic Gaussian populations only",
    "No production threat detection claims",
    "R135 temperatures frozen before fresh test generation",
    "Bootstrap uncertainty based on twelve trained instances",
    "Random ranking is a negative control",
    "Observed ranking does not authorize deployment",
    "No autonomous security response exercised",
    "Pooled population uses equal scenario proportions"
]

print("\n=== XI. EVIDENCE SEAL ===")

raw = (
    json.dumps(record, indent=2, sort_keys=True) + "\n"
).encode()

destination = out / "QUALIFICATION.json"
destination.write_bytes(raw)

evidence_digest = sha(raw)

(out / "SHA256SUMS").write_text(
    evidence_digest + "  QUALIFICATION.json\n"
)

require(
    sha(destination.read_bytes()) == evidence_digest,
    "Evidence integrity"
)

print(
    "Experiment validity",
    "PASS" if all(checks.values()) else "REVIEW"
)

print("Independent trained instances", SEEDS)
print("Fresh synthetic examples", SEEDS * 7 * 500)
print("Ranking methods", len(METHODS))
print("Coverage budgets", len(COVERAGES))
print("Bootstrap repetitions per comparison", 5000)
print("Elapsed seconds", record["elapsed_seconds"])
print("Private evidence", out)
print("Qualification SHA256", evidence_digest)
print("Production models modified 0")
print("Production telemetry accessed 0")
print("Database operations 0")
print("Network requests 0")
print("Checkout mutations 0")
print("Service restarts 0")
print("Candidate deployed False")
print("=== R136 COMPLETE ===")
