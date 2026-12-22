# Seraph R132–R158 lab-only defensive candidates

**Status: LAB-ONLY. NOT DEPLOYED. NOT WIRED INTO ANY SERVICE.**

These files are standalone experimental prototypes and recovered/repaired copies
from the Seraph campaign run on Valinor on 19–20 December 2026 (rounds R132–R158).
They were qualified in isolated laboratory evidence folders only
(`candidate_deployed: False` / `production_changes: False` in the campaign records).
They are archived here for review and provenance. Nothing in this directory is
imported by the Seraph backend, and none of it should be deployed without a
separate qualification and explicit approval.

Some files are code fragments or copies of qualification harnesses rather than
importable modules; they compile, but they are not intended to run as services.

Files are prefixed with their source round. Source folder attribution:

| File here | Source |
|---|---|
| r132_ISOLATION_FOREST_CANDIDATE.py | /data/byron/Seraph-R132-ax6_d4mh/ISOLATION_FOREST_CANDIDATE.py |
| r133_NEURAL_PERSISTENCE_CANDIDATE.py | /data/byron/Seraph-R133-0be1aym2/NEURAL_PERSISTENCE_CANDIDATE.py |
| r134_NEURAL_TRAINING_CANDIDATE.py | /data/byron/Seraph-R134-o5zuua_n/NEURAL_TRAINING_CANDIDATE.py |
| r135_NEURAL_CALIBRATION_CANDIDATE.py | /data/byron/Seraph-R135-21fupdf0/NEURAL_CALIBRATION_CANDIDATE.py |
| r136b_RECOVERED_R136.py | /data/byron/Seraph-R136B-whdt5rEe/RECOVERED_R136.py |
| r136c_ORIGINAL_R136.py | /data/byron/Seraph-R136C-h3b123fs/ORIGINAL_R136.py |
| r136c_REPAIRED_R136.py | /data/byron/Seraph-R136C-h3b123fs/REPAIRED_R136.py |
| r143_TEMPORAL_ALIGNMENT_CANDIDATE.py | /data/byron/Seraph-R143-WOAIxutI/TEMPORAL_ALIGNMENT_CANDIDATE.py |
| r144_EVIDENCE_ADMISSION_CANDIDATE.py | /data/byron/Seraph-R144-6jImpGlp/EVIDENCE_ADMISSION_CANDIDATE.py |
| r147c_ORIGINAL_R147.py | /data/byron/Seraph-R147C-dFp9bbXP/ORIGINAL_R147.py |
| r147c_REPAIRED_R147.py | /data/byron/Seraph-R147C-dFp9bbXP/REPAIRED_R147.py |
| r148_EVIDENCE_SNAPSHOT_CANDIDATE.py | /data/byron/Seraph-R148-Afl7kEn3/EVIDENCE_SNAPSHOT_CANDIDATE.py |
| r149_INDEPENDENT_RESULTS_CANDIDATE.py | /data/byron/Seraph-R149-IDGgsR2d/INDEPENDENT_RESULTS_CANDIDATE.py |
| r154_candidate.py | /data/byron/Seraph-R154-fUqj9g5k/candidate.py |
| r156c_RECOVERED_R156.py | /data/byron/Seraph-R156C-VmHA89da/RECOVERED_R156.py |
| r158_candidate.py | /data/byron/Seraph-R158-lmvTD3Yn/candidate.py |

`r136b_RECOVERED_R136.py` and `r136c_ORIGINAL_R136.py` are byte-identical.

Not included: qualification harnesses (`qualify.py`), repair driver scripts
(`repair.py`), JSON results, logs, and any runtime output or fixtures.
