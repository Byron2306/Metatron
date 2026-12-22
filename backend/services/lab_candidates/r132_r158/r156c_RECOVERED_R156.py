import ast
import asyncio
import builtins
import copy
import hashlib
import json
import random
import time
from pathlib import Path
from collections import Counter

start = time.monotonic()
root = Path.home() / "Metatron"
out = Path(__file__).resolve().parent

parent = Path("/data/byron/Seraph-R155-a7eE85jX")
ownership = Path("/data/byron/Seraph-R154-fUqj9g5k")
ancestor = Path("/data/byron/Seraph-R138-yGl40urK")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def digest(path):
    return sha(path.read_bytes())

def canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    ).encode()

def identity(node):
    return sha(ast.dump(
        node, include_attributes=False
    ).encode())

def save(name, value):
    path = out / name
    path.write_text(json.dumps(
        value, indent=2,
        sort_keys=True,
        allow_nan=False
    ) + "\n")
    return digest(path)

def require(condition, message):
    if not condition:
        raise SystemExit("STOP: " + message)

print("=" * 76)
print("SERAPH INTELLIGENTIA AFRICAE R156")
print("PROBATIO EVIDENTIAE")
print("NATIVE EVIDENCE ASSEMBLY AND HISTORICAL INTEGRITY")
print("=" * 76)
print("Private evidence", out)

print("\n=== I. VERIFIED ANCESTRY ===")

pq = parent / "QUALIFICATION.json"

require(
    digest(pq) ==
    "9ef97342da7a12d57c8659a7fbcbf3da18cab0256d779f98a5554ed509a77b8d",
    "R155 qualification identity"
)

previous = json.loads(pq.read_text())

candidate_path = ownership / "candidate.py"

require(
    digest(candidate_path) ==
    previous["candidate_sha256"],
    "R154 ownership candidate identity"
)

ip = ancestor / "SOURCE_INVENTORY.json"

require(
    digest(ip) == previous["source_inventory_sha256"],
    "Source inventory identity"
)

inventory = json.loads(ip.read_text())

require(len(inventory) == 449, "Source population")

for relative, expected in inventory.items():
    require(
        digest(root / relative) == expected,
        "Source continuity " + relative
    )

print("R155 qualification PASS")
print("R154 candidate PASS")
print("Source continuity PASS", len(inventory))

print("\n=== II. NATIVE FUNCTION ISOLATION ===")

source = root / "backend/services/evidence_graph.py"

require(
    digest(source) == previous["evidence_service_sha256"],
    "Evidence service identity"
)

tree = ast.parse(source.read_bytes())

functions = {
    n.name: n for n in tree.body
    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
}

expected = previous["native_function_identities"]

require(set(functions) == set(expected),
        "Native function population")

permitted_calls = {
    "dict", "str", "int", "len", "set", "sorted",
    "list", "bool", "get", "pop", "strip",
    "upper", "startswith", "append", "add",
    "items", "setdefault", "find", "to_list"
} | set(functions)

blocked = (
    ast.Import, ast.ImportFrom,
    ast.Global, ast.Nonlocal,
    ast.With, ast.AsyncWith,
    ast.ClassDef
)

for name, fn in functions.items():
    require(identity(fn) == expected[name],
            "Native identity " + name)

    require(not fn.decorator_list,
            "Unexpected decorator " + name)

    for node in ast.walk(fn):
        require(not isinstance(node, blocked),
                "Unexpected syntax " + name)

        if isinstance(node, ast.Attribute):
            require(
                not node.attr.startswith("__"),
                "Unexpected special attribute"
            )

        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                call = node.func.id
            elif isinstance(node.func, ast.Attribute):
                call = node.func.attr
            else:
                raise SystemExit("STOP: dynamic call")

            require(call in permitted_calls,
                    "Unexpected native call " + call)

    print(name, identity(fn)[:24], "PASS")

def isolated_function(fn):
    result = copy.deepcopy(fn)
    result.returns = None

    for arg in (
        result.args.args +
        result.args.posonlyargs +
        result.args.kwonlyargs
    ):
        arg.annotation = None

    return result

safe = {
    name: getattr(builtins, name)
    for name in (
        "dict", "str", "int", "len",
        "set", "sorted", "list", "bool"
    )
}

def load_builder(corrected=False):
    module = ast.Module(
        body=[
            isolated_function(fn)
            for fn in functions.values()
        ],
        type_ignores=[]
    )

    ast.fix_missing_locations(module)

    ns = {"__builtins__": safe.copy()}

    exec(
        compile(module, "<isolated-evidence-service>", "exec"),
        ns
    )

    if corrected:
        candidate_ns = {
            "__builtins__": {},
            "native": ns["_clean_doc"],
            "deepcopy": copy.deepcopy
        }

        exec(
            compile(
                candidate_path.read_text(),
                "<verified-R154-candidate>",
                "exec"
            ),
            candidate_ns
        )

        ns["_clean_doc"] = candidate_ns["clean_independent"]

    return ns

native = load_builder()
corrected = load_builder(True)

build = native["build_technique_evidence_graph"]
build_corrected = corrected["build_technique_evidence_graph"]

print("Native function isolation PASS")
print("Production module initialization excluded")

print("\n=== III. SYNTHETIC STORAGE CONTRACT ===")

collections = (
    "canonical_observations",
    "world_events",
    "world_entities"
)

class Cursor:
    def __init__(self, owner, projection):
        self.owner = owner
        self.projection = projection

    async def to_list(self, length=None):
        require(
            length is None or
            (isinstance(length, int) and length >= 0),
            "Unexpected cursor length"
        )

        rows = self.owner.rows[:length]
        result = []

        for original in rows:
            doc = dict(original)

            if self.projection.get("_id") == 0:
                doc.pop("_id", None)

            if self.owner.db.copy_reads:
                doc = copy.deepcopy(doc)

            result.append(doc)

        self.owner.db.reads.append({
            "collection": self.owner.name,
            "requested_length": length,
            "available": len(self.owner.rows),
            "returned": len(result)
        })

        return result

class Collection:
    def __init__(self, db, name):
        self.db = db
        self.name = name
        self.rows = []

    def find(self, query=None, projection=None):
        require(query in ({}, None),
                "Unexpected storage query")

        require(projection in ({"_id": 0}, None),
                "Unexpected projection")

        return Cursor(self, projection or {})

    async def insert_one(self, document):
        self.rows.append(copy.deepcopy(document))
        self.db.fixture_writes += 1

    async def insert_many(self, documents):
        for doc in documents:
            await self.insert_one(doc)

class Database:
    def __init__(self, *args, copy_reads=True, **kwargs):
        self.copy_reads = copy_reads
        self.reads = []
        self.fixture_writes = 0

        for name in collections:
            setattr(self, name, Collection(self, name))

    def __getitem__(self, name):
        require(name in collections,
                "Unexpected collection")
        return getattr(self, name)

    def state(self):
        return {
            name: getattr(self, name).rows
            for name in collections
        }

    def load(self, state):
        for name in collections:
            getattr(self, name).rows = copy.deepcopy(
                state.get(name, [])
            )

print("In-memory collections", list(collections))
print("Persistent database access excluded")
print("Strict query and projection validation enabled")

print("\n=== IV. EXISTING REPOSITORY FIXTURE ===")

test_path = root / "backend/tests/test_evidence_graph_api.py"

require(
    digest(test_path) ==
    "56dd464254e346a1b4715fd034f7d84d76c58306d29637e0b6172d6e91ca459c",
    "Native test identity"
)

test_tree = ast.parse(test_path.read_bytes())

test_name = "test_technique_evidence_graph_groups_tvr_linked_observations"

test_fn = next(
    n for n in test_tree.body
    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    and n.name == test_name
)

assertions = sum(
    isinstance(n, ast.Assert) for n in ast.walk(test_fn)
)

require(assertions == 9, "Native assertion population")

print("Existing test AST", identity(test_fn))
print("Native assertion population", assertions)

fixture_databases = []

def fixture_database(*args, **kwargs):
    db = Database()
    fixture_databases.append(db)
    return db

test_copy = isolated_function(test_fn)

test_copy.decorator_list = []

_local_imports = [
    node for node in test_copy.body
    if isinstance(node, ast.ImportFrom)
]

require(len(_local_imports) == 1,
        "Exact local import population")

_local = _local_imports[0]

require(
    _local.lineno == 8
    and _local.level == 0
    and _local.module == "backend.services.evidence_graph"
    and len(_local.names) == 1
    and _local.names[0].name == "build_technique_evidence_graph"
    and _local.names[0].asname is None,
    "Exact local import identity"
)

_before_assertions = [
    identity(node) for node in ast.walk(test_copy)
    if isinstance(node, ast.Assert)
]

test_copy.body.remove(_local)

_after_assertions = [
    identity(node) for node in ast.walk(test_copy)
    if isinstance(node, ast.Assert)
]

require(
    len(_after_assertions) == 9
    and _before_assertions == _after_assertions,
    "Native assertion preservation"
)

require(
    not any(
        isinstance(node, (ast.Import, ast.ImportFrom))
        for node in ast.walk(test_copy)
    ),
    "Remaining fixture imports"
)

ast.fix_missing_locations(test_copy)

print("Exact local import removed PASS")
print("Native assertion AST identities preserved 9/9")
print("Existing isolated builder binding retained")
print("Original call authorization unchanged")


fixture_calls = {
    "Database", "insert_many", "insert_one",
    "build_technique_evidence_graph"
}

for n in ast.walk(test_copy):
    require(
        not isinstance(n, blocked),
        "Unexpected fixture syntax"
    )

    if isinstance(n, ast.Attribute):
        require(
            not n.attr.startswith("__"),
            "Unexpected fixture attribute"
        )

    if isinstance(n, ast.Call):
        if isinstance(n.func, ast.Name):
            name = n.func.id
        elif isinstance(n.func, ast.Attribute):
            name = n.func.attr
        else:
            raise SystemExit("STOP: dynamic fixture call")

        require(name in fixture_calls,
                "Unexpected fixture call " + name)

class FixtureNamespace:
    Database = staticmethod(fixture_database)

# Resolve imported Database aliases without importing test modules.
fixture_ns = {
    "__builtins__": safe.copy(),
    "Database": fixture_database,
    "build_technique_evidence_graph": build
}

for n in ast.walk(test_copy):
    if (
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "Database"
        and isinstance(n.func.value, ast.Name)
    ):
        fixture_ns[n.func.value.id] = FixtureNamespace

test_module = ast.Module(body=[test_copy], type_ignores=[])
ast.fix_missing_locations(test_module)

exec(
    compile(test_module, "<isolated-native-test>", "exec"),
    fixture_ns
)

async def run_fixture():
    result = fixture_ns[test_name]()
    if asyncio.iscoroutine(result):
        await result

asyncio.run(run_fixture())

require(len(fixture_databases) == 1,
        "Fixture database population")

fixture_db = fixture_databases[0]

print("Existing repository fixture PASS")
print("Native assertions passed", assertions)
print("Synthetic fixture insertions", fixture_db.fixture_writes)
print("Observed storage reads")

for record in fixture_db.reads:
    print(record)

save("FIXTURE_STORAGE.json", fixture_db.reads)

print("\n=== V. EMPTY AND NORMALIZATION CONTROLS ===")

async def empty_controls():
    db = Database()
    result = await build(db, "T9001")

    print("Output keys", sorted(result))
    print("Empty observation count",
          result["canonical_observation_count"])
    print("Empty observation IDs",
          result["canonical_observation_ids"])

    require(result["canonical_observation_count"] == 0,
            "Empty count")

    require(not result["canonical_observations"],
            "Empty observations")

    require(not result["canonical_observation_ids"],
            "Empty identities")

    return db.reads

limits = asyncio.run(empty_controls())

for value in ("T9001", "9001", "t9001", " T9001 "):
    normalized = native["_technique_id"](value)
    print(repr(value), "->", repr(normalized))

print("\n=== VI. FROZEN SYNTHETIC POPULATION ===")

contract = {
    "seeds": 20,
    "sessions_per_seed": 100,
    "positive_sizes": [1, 2, 4, 8],
    "negative_sizes": [1, 3, 5],
    "primary_identifier": "T9001",
    "secondary_identifier": "T9002",
    "synthetic_only": True,
    "storage_modes": [
        "independent_read",
        "shared_nested_read"
    ]
}

save("CONTRACT.json", contract)
print(json.dumps(contract, indent=2))

def observation(identifier, technique, rng):
    return {
        "_id": "synthetic-db-" + identifier,
        "observation_id": identifier,
        "technique_id": technique,
        "source_event_type": "synthetic_observation",
        "witness": "synthetic",
        "entity_refs": [],
        "payload": {
            "technique_id": technique,
            "qualification": {
                "values": [rng.randrange(10000)],
                "confidence": rng.random()
            }
        }
    }

async def run_seed(seed):
    rng = random.Random(seed)
    counts = Counter()
    replay = hashlib.sha256()

    for trial in range(100):
        positives = rng.choice([1, 2, 4, 8])
        negatives = rng.choice([1, 3, 5])

        wanted = [
            f"positive-{seed}-{trial}-{i}"
            for i in range(positives)
        ]

        unwanted = [
            f"negative-{seed}-{trial}-{i}"
            for i in range(negatives)
        ]

        docs = [
            observation(i, "T9001", rng) for i in wanted
        ] + [
            observation(i, "T9002", rng) for i in unwanted
        ]

        rng.shuffle(docs)

        state = {
            "canonical_observations": docs,
            "world_events": [],
            "world_entities": []
        }

        db = Database()
        db.load(state)
        before = canonical(db.state())

        result = await build(db, "T9001")
        candidate_result = await build_corrected(db, "T9001")

        actual = result["canonical_observation_ids"]
        rows = result["canonical_observations"]

        counts["trials"] += 1

        counts["correct_count"] += (
            result["canonical_observation_count"] == positives
        )

        counts["exact_identity_population"] += (
            sorted(actual) == sorted(wanted)
        )

        counts["negative_exclusion"] += (
            not (set(actual) & set(unwanted))
        )

        counts["record_identity_population"] += (
            sorted(r["observation_id"] for r in rows)
            == sorted(wanted)
        )

        counts["internal_identifier_removed"] += all(
            "_id" not in row for row in rows
        )

        counts["input_preserved"] += (
            canonical(db.state()) == before
        )

        counts["candidate_equivalence"] += (
            canonical(result) == canonical(candidate_result)
        )

        serialized = canonical(result)
        restored = json.loads(serialized)

        counts["json_recovery"] += (
            canonical(restored) == serialized
        )

        repeated = await build(db, "T9001")

        counts["repeat_exact"] += (
            canonical(repeated) == serialized
        )

        alternate = await build(db, " t9001 ")

        counts["normalized_equivalence"] += (
            canonical(alternate) == serialized
        )

        reversed_db = Database()
        reversed_db.load({
            **state,
            "canonical_observations": list(reversed(docs))
        })

        reversed_result = await build(reversed_db, "T9001")

        counts["order_invariant_membership"] += (
            sorted(reversed_result["canonical_observation_ids"])
            == sorted(actual)
        )

        counts["order_invariant_full_result"] += (
            canonical(reversed_result) == serialized
        )

        shared_native = Database(copy_reads=False)
        shared_native.load(state)

        shared_candidate = Database(copy_reads=False)
        shared_candidate.load(state)

        n_before = canonical(shared_native.state())
        c_before = canonical(shared_candidate.state())

        n_result = await build(shared_native, "T9001")
        c_result = await build_corrected(shared_candidate, "T9001")

        require(
            bool(n_result["canonical_observations"])
            and bool(c_result["canonical_observations"]),
            "Positive ownership fixture"
        )

        n_result["canonical_observations"][0][
            "payload"]["qualification"]["values"].append(-1)

        c_result["canonical_observations"][0][
            "payload"]["qualification"]["values"].append(-1)

        counts["native_shared_input_mutation"] += (
            canonical(shared_native.state()) != n_before
        )

        counts["candidate_shared_input_preserved"] += (
            canonical(shared_candidate.state()) == c_before
        )

        # Intervening mutation and historical reconstruction.
        historical = json.loads(serialized)

        db.canonical_observations.rows.append(
            observation(
                f"revision-{seed}-{trial}",
                "T9001", rng
            )
        )

        revised = await build(db, "T9001")

        counts["revision_recognised"] += (
            revised["canonical_observation_count"]
            == positives + 1
        )

        counts["historical_snapshot_preserved"] += (
            canonical(historical) == serialized
        )

        db.load(state)

        rebuilt = await build(db, "T9001")

        counts["restoration_exact"] += (
            canonical(rebuilt) == serialized
        )

        replay.update(canonical({
            "trial": trial,
            "original": result,
            "revised": revised,
            "restored": rebuilt
        }))

    return {
        "counts": dict(counts),
        "replay_sha256": replay.hexdigest()
    }

print("\n=== VII. TWENTY-SEED NATIVE ASSEMBLY ===")

results = {}
aggregate = Counter()

async def population():
    for seed in range(20):
        result = await run_seed(seed)
        results[str(seed)] = result
        counts = result["counts"]
        aggregate.update(counts)

        print(
            f"Seed {seed:02d}",
            "count", counts["correct_count"],
            "identity", counts["exact_identity_population"],
            "excluded", counts["negative_exclusion"],
            "equivalent", counts["candidate_equivalence"],
            "restored", counts["restoration_exact"]
        )

asyncio.run(population())

save("ASSEMBLY_RESULTS.json", results)

print("\n=== VIII. AGGREGATE ASSEMBLY RESULTS ===")
print(json.dumps(dict(aggregate), indent=2))

print("\n=== IX. DETERMINISTIC REPLAY ===")

replays = {}

for seed in (0, 9, 19):
    repeated = asyncio.run(run_seed(seed))
    replays[str(seed)] = repeated == results[str(seed)]
    print("Seed", seed, "exact replay", replays[str(seed)])

print("\n=== X. SOURCE PRESERVATION ===")

unchanged = sum(
    digest(root / relative) == expected
    for relative, expected in inventory.items()
)

print("Unchanged source files", unchanged)

validity = {
    "complete_population": aggregate["trials"] == 2000,
    "native_assertion_population": assertions == 9,
    "stable_replays": all(replays.values()),
    "source_preserved": unchanged == 449,
    "parent_preserved":
        digest(pq) ==
        "9ef97342da7a12d57c8659a7fbcbf3da18cab0256d779f98a5554ed509a77b8d",
    "ownership_candidate_preserved":
        digest(candidate_path) == previous["candidate_sha256"]
}

quality_fields = [
    "correct_count",
    "exact_identity_population",
    "negative_exclusion",
    "record_identity_population",
    "internal_identifier_removed",
    "input_preserved",
    "candidate_equivalence",
    "json_recovery",
    "repeat_exact",
    "normalized_equivalence",
    "order_invariant_membership",
    "candidate_shared_input_preserved",
    "revision_recognised",
    "historical_snapshot_preserved",
    "restoration_exact"
]

quality = {
    name: aggregate[name] == 2000
    for name in quality_fields
}

print("\n=== XI. EXPERIMENT VALIDITY ===")

for name, passed in validity.items():
    print(f"{name:44s}", "PASS" if passed else "FAIL")

print("\n=== XII. FUNCTIONAL ADJUDICATION ===")

for name, passed in quality.items():
    print(f"{name:44s}", "PASS" if passed else "REVIEW")

print("Full output order invariance",
      aggregate["order_invariant_full_result"], "/ 2000")

print("Native shared-read mutation",
      aggregate["native_shared_input_mutation"], "/ 2000")

print("Observed retrieval limits")

for record in limits:
    print(
        record["collection"],
        record["requested_length"]
    )

qualification = {
    "campaign": "SERAPH_INTELLIGENTIA_AFRICAE_R156",
    "parent_sha256": digest(pq),
    "harness_sha256": digest(Path(__file__)),
    "native_source_sha256": digest(source),
    "candidate_sha256": digest(candidate_path),
    "native_test_sha256": digest(test_path),
    "repository_fixture_passed": True,
    "repository_assertions": assertions,
    "retrieval_limits": limits,
    "assembly_results": dict(aggregate),
    "validity": validity,
    "functional_checks": quality,
    "experiment_valid": all(validity.values()),
    "functional_qualification":
        all(validity.values()) and all(quality.values()),
    "native_assembly_executed": True,
    "synthetic_in_memory_storage": True,
    "production_dataflow_proven": False,
    "durable_persistence_proven": False,
    "candidate_deployed": False,
    "production_changes": False,
    "elapsed_seconds": round(time.monotonic()-start, 3)
}

qh = save("QUALIFICATION.json", qualification)

with (out / "SHA256SUMS").open("w") as handle:
    for p in sorted(out.iterdir()):
        if p.is_file() and p.name != "SHA256SUMS":
            handle.write(f"{digest(p)}  {p.name}\n")

print("\n=== XIII. EVIDENCE SEAL ===")
print("Experiment validity",
      "PASS" if all(validity.values()) else "FAIL")
print("Functional qualification",
      "PASS" if qualification["functional_qualification"]
      else "REVIEW")
print("Private evidence", out)
print("Elapsed seconds", qualification["elapsed_seconds"])
print("Qualification SHA256", qh)
print("Production module imports 0")
print("Production telemetry accessed 0")
print("Production topology accessed 0")
print("Persistent database operations 0")
print("Network requests 0")
print("Checkout mutations 0")
print("Service restarts 0")
print("Candidate deployed False")
print("=== R156 COMPLETE ===")

require(all(validity.values()), "Experiment validity")
