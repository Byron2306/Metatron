
from datetime import datetime, timezone
import statistics

def parse_timestamp(value):
    if not isinstance(value, str):
        return None

    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            return None

        return parsed.astimezone(timezone.utc)

    except (ValueError, TypeError, OverflowError):
        return None

def aligned_features(events, category_mapping):
    records = []

    for index, event in enumerate(events):
        category = category_mapping.get(
            event.get("command")
        )

        timestamp = parse_timestamp(
            event.get("timestamp")
        )

        records.append(
            (index, category, timestamp)
        )

    temporal_pairs = []
    switch_pairs = []
    category_switches = 0
    rejected_pairs = 0

    for left, right in zip(records, records[1:]):
        i, category_a, time_a = left
        j, category_b, time_b = right

        changed = (
            category_a is not None
            and category_b is not None
            and category_a != category_b
        )

        if changed:
            category_switches += 1

        if time_a is None or time_b is None:
            rejected_pairs += 1
            continue

        delay = (time_b-time_a).total_seconds()*1000

        if not 0 < delay < 60000:
            rejected_pairs += 1
            continue

        temporal_pairs.append((i,j,delay))

        if changed:
            switch_pairs.append((i,j,delay))

    delays = [x[2] for x in temporal_pairs]
    switches = [x[2] for x in switch_pairs]

    total_pairs = max(0, len(records)-1)

    complete = (
        total_pairs > 0
        and len(temporal_pairs) == total_pairs
    )

    velocity = None

    if complete:
        duration = (
            records[-1][2]-records[0][2]
        ).total_seconds()

        if duration > 0:
            velocity = len(records)/duration

    return {
        "avg_inter_command_delay":
            statistics.mean(delays) if delays else None,
        "delay_variance":
            statistics.pstdev(delays)
            if len(delays) >= 2 else None,
        "command_velocity": velocity,
        "tool_switch_count": category_switches,
        "tool_switch_latency":
            statistics.mean(switches) if switches else None,
        "valid_pairs": len(temporal_pairs),
        "valid_switch_pairs": len(switch_pairs),
        "rejected_pairs": rejected_pairs,
        "total_pairs": total_pairs,
        "coverage":
            len(temporal_pairs)/total_pairs
            if total_pairs else 0.0,
        "complete_timing": complete,
        "temporal_edges": [
            [i,j] for i,j,_ in temporal_pairs
        ],
        "switch_edges": [
            [i,j] for i,j,_ in switch_pairs
        ]
    }
