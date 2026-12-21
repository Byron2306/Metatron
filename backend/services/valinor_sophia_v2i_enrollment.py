"""V2I: verifier-controlled AK enrollment lookup.

Offline component. Registry provisioning is outside this module.
No TPM operations or constitutional authority.
"""
import hashlib
import hmac
import json
from pathlib import Path

def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

class AKEnrollmentRegistry:

    def __init__(self, registry_path):
        self.registry_path = Path(registry_path)

    def authorize(self, *, ak_name_hex, public_key_sha256):
        return False

def authorize_machine_bound(registry_path, *, machine_id, ak_name_hex, public_key_sha256):
    """Strict offline enrollment lookup; not independent authority."""
    if not all((isinstance(value, str) and value for value in (machine_id, ak_name_hex, public_key_sha256))):
        return False
    try:
        registry = json.loads(Path(registry_path).read_text())
    except (OSError, ValueError):
        return False
    if not isinstance(registry, dict):
        return False
    if registry.get('schema') != 'dio.valinor.ak_enrollment.v1':
        return False
    if registry.get('authority') != 'VERIFIER_CONTROLLED':
        return False
    entries = registry.get('authorized_keys')
    if not isinstance(entries, list):
        return False
    matched = False
    for entry in entries:
        if not isinstance(entry, dict):
            return False
        if set(entry) != {'machine_id', 'ak_name_hex', 'public_key_sha256', 'enabled'}:
            return False
        if type(entry['enabled']) is not bool:
            return False
        if not all((isinstance(entry[field], str) for field in ('machine_id', 'ak_name_hex', 'public_key_sha256'))):
            return False
        if entry['enabled']:
            identity_matches = hmac.compare_digest(entry['machine_id'], machine_id) and hmac.compare_digest(entry['ak_name_hex'], ak_name_hex) and hmac.compare_digest(entry['public_key_sha256'], public_key_sha256)
            matched = matched or identity_matches
    return matched
