import tempfile
import unittest
from pathlib import Path

from backend.services.valinor_sophia_v2i_registry import V2IRegistry


class TestV2IContainment(unittest.TestCase):

    def test_unauthenticated_finalization_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = V2IRegistry(Path(tmp) / "registry.db")

            with self.assertRaisesRegex(
                PermissionError,
                "unauthenticated_finalization_disabled",
            ):
                registry.finalize(
                    verification_passed=True,
                    verified_ak_name="forged-ak",
                    evidence_sha256="a" * 64,
                )

    def test_legacy_bypass_absent(self):
        self.assertFalse(
            hasattr(V2IRegistry, "_legacy_unsafe_finalize")
        )

    def test_registry_has_no_acceptance_transition(self):
        source = Path(
            "backend/services/valinor_sophia_v2i_registry.py"
        ).read_text()

        self.assertNotIn("SET state='ACCEPTED'", source)
        self.assertNotIn("def _legacy_unsafe_finalize", source)


if __name__ == "__main__":
    unittest.main()
