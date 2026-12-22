
from copy import deepcopy

class IndependentHuntingResults:
    def __init__(self, engine):
        self._engine = engine

    def hunt_process(self, data, behavior_context=None):
        result = self._engine.hunt_process(
            data,
            behavior_context=behavior_context
        )
        return deepcopy(result)

    def hunt_network(self, data, behavior_context=None):
        result = self._engine.hunt_network(
            data,
            behavior_context=behavior_context
        )
        return deepcopy(result)

    def hunt_all(self, telemetry):
        result = self._engine.hunt_all(telemetry)
        return deepcopy(result)

    def history_snapshot(self):
        return deepcopy(self._engine.matches)
