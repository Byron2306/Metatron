
from copy import deepcopy
from dataclasses import asdict

def independent_snapshot(match):
    return deepcopy(asdict(match))
