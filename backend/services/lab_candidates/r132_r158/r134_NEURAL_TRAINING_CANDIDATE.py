
import math
import random

def gradients(model, batch):
    d = model.input_size
    h = model.hidden_size
    k = model.output_size

    if not batch:
        raise ValueError("empty batch")

    gw1 = [[0.0] * h for _ in range(d)]
    gb1 = [0.0] * h
    gw2 = [[0.0] * k for _ in range(h)]
    gb2 = [0.0] * k

    loss = 0.0

    for x, label in batch:
        if len(x) != d:
            raise ValueError("incorrect feature dimensions")

        if not isinstance(label, int) or not 0 <= label < k:
            raise ValueError("invalid label")

        if not all(math.isfinite(v) for v in x):
            raise ValueError("nonfinite feature")

        hidden = []

        for j in range(h):
            value = model.b1[j]

            for i in range(d):
                value += x[i] * model.w1[i][j]

            hidden.append(max(0.0, value))

        probs = model.forward(x)

        if not all(math.isfinite(p) for p in probs):
            raise ArithmeticError("nonfinite probabilities")

        loss -= math.log(max(probs[label], 1e-300))

        delta = list(probs)
        delta[label] -= 1.0

        for c in range(k):
            gb2[c] += delta[c]

        for j in range(h):
            activation = hidden[j]

            if activation <= 0.0:
                continue

            back = 0.0

            for c in range(k):
                gw2[j][c] += activation * delta[c]
                back += model.w2[j][c] * delta[c]

            gb1[j] += back

            for i in range(d):
                gw1[i][j] += x[i] * back

    scale = 1.0 / len(batch)

    return {
        "w1": [[v * scale for v in row] for row in gw1],
        "b1": [v * scale for v in gb1],
        "w2": [[v * scale for v in row] for row in gw2],
        "b2": [v * scale for v in gb2],
        "loss": loss * scale
    }

def apply_gradients(model, grad, learning_rate):
    if not math.isfinite(learning_rate) or learning_rate <= 0:
        raise ValueError("invalid learning rate")

    proposed = {}

    for field in ("w1", "w2"):
        old = getattr(model, field)

        proposed[field] = [
            [
                value - learning_rate * g
                for value, g in zip(row, grow)
            ]
            for row, grow in zip(old, grad[field])
        ]

    for field in ("b1", "b2"):
        proposed[field] = [
            value - learning_rate * g
            for value, g in zip(
                getattr(model, field),
                grad[field]
            )
        ]

    values = (
        proposed["b1"] + proposed["b2"]
        + [v for row in proposed["w1"] for v in row]
        + [v for row in proposed["w2"] for v in row]
    )

    if not all(math.isfinite(v) for v in values):
        raise ArithmeticError("nonfinite parameter")

    for field, values in proposed.items():
        setattr(model, field, values)

def fit(model, training, epochs=15,
        batch_size=20, learning_rate=0.08, seed=0):

    if not training:
        raise ValueError("empty training population")

    rng = random.Random(seed)
    data = list(training)
    history = []

    for epoch in range(epochs):
        rng.shuffle(data)
        losses = []

        for start in range(0, len(data), batch_size):
            batch = data[start:start+batch_size]
            grad = gradients(model, batch)
            apply_gradients(model, grad, learning_rate)
            losses.append(grad["loss"])

        history.append(sum(losses) / len(losses))

    return history
