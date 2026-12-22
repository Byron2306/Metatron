
import math

FIELDS = (
    "avg_inter_command_delay",
    "delay_variance",
    "command_velocity",
    "tool_switch_latency"
)

def valid_measurement(value):
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )

def admit(signature, coverage, evaluator):
    if (
        not isinstance(coverage, (int, float))
        or isinstance(coverage, bool)
        or not math.isfinite(coverage)
        or not 0 <= coverage <= 1
    ):
        return {
            "state": "INVALID_COVERAGE",
            "assessment": None
        }

    unavailable = [
        field for field in FIELDS
        if not valid_measurement(signature.get(field))
    ]

    if unavailable or coverage < 1.0:
        return {
            "state": "INSUFFICIENT_TEMPORAL_EVIDENCE",
            "assessment": None,
            "unavailable_count": len(unavailable),
            "coverage": coverage
        }

    result = evaluator(dict(signature))

    if result.get("status") != "returned":
        return {
            "state": "EVALUATION_ERROR",
            "assessment": None
        }

    if not all(
        result.get(key) is True
        for key in ("finite", "bounded", "complementary")
    ):
        return {
            "state": "INVALID_ASSESSMENT",
            "assessment": None
        }

    return {
        "state": "ASSESSED",
        "assessment": result
    }
