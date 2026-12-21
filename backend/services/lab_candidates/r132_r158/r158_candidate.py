
class CompleteCursor:
    def __init__(self, rows):
        self.rows = rows

    async def to_list(self, length=None):
        # The input is an already admitted complete population.
        # This laboratory adapter supplies that population
        # to the unchanged native assembly implementation.
        return list(self.rows)

class CompleteCollection:
    def __init__(self, rows):
        self.rows = rows

    def find(self, query=None, projection=None):
        if query not in ({}, None):
            raise ValueError("unsupported_query")

        if projection not in ({"_id": 0}, None):
            raise ValueError("unsupported_projection")

        result = []

        for source in self.rows:
            doc = dict(source)

            if projection and projection.get("_id") == 0:
                doc.pop("_id", None)

            result.append(doc)

        return CompleteCursor(result)

class CompleteDatabase:
    def __init__(self, admitted):
        for name in collections:
            setattr(self, name, CompleteCollection(admitted[name]))

async def complete_assembly(
    state,
    technique,
    page_size=512,
    per_collection_budget=12000,
    total_budget=24000,
    fail_at=None
):
    if (
        type(page_size) is not int or page_size <= 0
        or type(per_collection_budget) is not int
        or per_collection_budget < 0
        or type(total_budget) is not int
        or total_budget < 0
    ):
        raise ValueError("invalid_budget")

    coverage = {}
    admitted = {}
    total = 0

    try:
        for name in collections:
            rows = state.get(name, [])

            if not isinstance(rows, list):
                raise TypeError("invalid_collection")

            coverage[name] = {
                "available": len(rows),
                "retrieved": 0,
                "pages": 0,
                "complete": False
            }

        for name in collections:
            rows = state.get(name, [])
            record = coverage[name]
            admitted[name] = []

            for offset in range(0, len(rows), page_size):
                if fail_at == (name, record["pages"]):
                    raise RuntimeError("synthetic_read_failure")

                end = min(offset + page_size, len(rows))

                if (
                    end > per_collection_budget
                    or total + (end - offset) > total_budget
                ):
                    return {
                        "state": "INCOMPLETE",
                        "reason": "retrieval_budget",
                        "coverage": coverage,
                        "graph": None,
                        "builder_calls": 0
                    }

                page = deepcopy(rows[offset:end])

                admitted[name].extend(page)
                record["pages"] += 1
                record["retrieved"] += len(page)
                total += len(page)

            record["complete"] = (
                record["retrieved"] == record["available"]
            )

        if not all(c["complete"] for c in coverage.values()):
            return {
                "state": "INCOMPLETE",
                "reason": "population_mismatch",
                "coverage": coverage,
                "graph": None,
                "builder_calls": 0
            }

    except Exception as exc:
        return {
            "state": "UNAVAILABLE",
            "reason": type(exc).__name__,
            "coverage": coverage,
            "graph": None,
            "builder_calls": 0
        }

    db = CompleteDatabase(admitted)

    try:
        graph = await build_corrected(db, technique)
    except Exception as exc:
        return {
            "state": "UNAVAILABLE",
            "reason": type(exc).__name__,
            "coverage": coverage,
            "graph": None,
            "builder_calls": 1
        }

    return {
        "state": "COMPLETE",
        "reason": None,
        "coverage": coverage,
        "graph": graph,
        "builder_calls": 1
    }
