"""V2I-014: verifier-owned, fail-closed policy."""

from dataclasses import dataclass


@dataclass(frozen=True)
class VerifierPolicy:
    require_tpm_quote_verification: bool = True
    require_verifier_nonce: bool = True
    require_sigstore: bool = False
    allow_attested_only_boot: bool = False
    allow_missing_boot_measurement_for_live_proof: bool = False


PRODUCTION_POLICY = VerifierPolicy()


def resolve_policy(request=None):
    """Return verifier-owned policy, never claimant-selected flags."""
    return PRODUCTION_POLICY


def reject_policy_override(request):
    """Reject requests attempting to specify verifier policy controls."""
    if not isinstance(request, dict):
        return {
            "ok": False,
            "reason": "invalid_request",
        }

    protected = set(VerifierPolicy.__dataclass_fields__)
    attempted = sorted(protected.intersection(request))

    if attempted:
        return {
            "ok": False,
            "reason": "claimant_policy_override",
            "fields": attempted,
        }

    return {
        "ok": True,
        "policy": PRODUCTION_POLICY,
    }
