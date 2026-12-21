
import math

def calibrate(probabilities, temperature):
    if not math.isfinite(temperature) or temperature <= 0:
        raise ValueError("invalid temperature")

    if not probabilities:
        raise ValueError("empty probability vector")

    if not all(
        math.isfinite(p) and 0 <= p <= 1
        for p in probabilities
    ):
        raise ValueError("invalid probability")

    if abs(sum(probabilities) - 1.0) > 1e-6:
        raise ValueError("unnormalized probabilities")

    if temperature == 1.0:
        return list(probabilities)

    logits = [
        math.log(max(p, 1e-300)) / temperature
        for p in probabilities
    ]

    maximum = max(logits)
    values = [math.exp(v - maximum) for v in logits]
    total = sum(values)

    return [v / total for v in values]

def calibration_loss(samples, temperature):
    return sum(
        -math.log(max(calibrate(p, temperature)[y], 1e-300))
        for p, y in samples
    ) / len(samples)

def fit_temperature(samples):
    if not samples:
        raise ValueError("empty calibration population")

    temperatures = [
        0.4, 0.5, 0.6, 0.7, 0.8, 0.9,
        1.0, 1.1, 1.2, 1.3, 1.4, 1.5,
        1.6, 1.8, 2.0, 2.25, 2.5,
        2.75, 3.0, 3.5, 4.0, 5.0,
        6.0, 8.0, 10.0
    ]

    losses = [
        (calibration_loss(samples, t), t)
        for t in temperatures
    ]

    return min(losses)[1]
