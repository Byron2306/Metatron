"""V2I-027: offline PCR policy validation, without attestation authority."""

import hmac

REQUIRED_PCRS = ("0", "1", "7", "11")


def evaluate_pcr_policy(observed, trusted_baseline):
    refuse = {
        "ok": False,
        "measured_state_authorized": False,
        "hardware_attestation_authorized": False,
        "constitutional_release_authorized": False,
    }

    if not isinstance(observed, dict):
        return {**refuse, "reason": "invalid_observed_pcrs"}

    if not isinstance(trusted_baseline, dict):
        return {**refuse, "reason": "missing_trusted_baseline"}

    if set(observed) != set(REQUIRED_PCRS):
        return {**refuse, "reason": "incomplete_observed_pcrs"}

    if set(trusted_baseline) != set(REQUIRED_PCRS):
        return {**refuse, "reason": "incomplete_trusted_baseline"}

    for index in REQUIRED_PCRS:
        actual = observed[index]
        expected = trusted_baseline[index]

        for value in (actual, expected):
            if (
                not isinstance(value, str)
                or len(value) != 64
                or any(c not in "0123456789abcdef" for c in value)
            ):
                return {**refuse, "reason": "invalid_pcr_digest"}

        if index == "11" and actual == "0" * 64:
            return {**refuse, "reason": "pcr11_zero"}

        if not hmac.compare_digest(actual, expected):
            return {
                **refuse,
                "reason": "pcr_mismatch",
                "pcr": index,
            }

    return {
        "ok": True,
        "status": "PCR_VALUES_MATCH_SUPPLIED_BASELINE",
        "measured_state_authorized": False,
        "hardware_attestation_authorized": False,
        "constitutional_release_authorized": False,
    }
