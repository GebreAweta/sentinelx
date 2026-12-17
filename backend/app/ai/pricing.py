"""Conservative, static price table for token accounting.

Prices are USD per million tokens and are intentionally simple. Unknown models
are accounted at 0.0 rather than inventing a charge.
"""

from __future__ import annotations

_PRICES_PER_MILLION: dict[str, tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1": (2.00, 8.00),
    "claude-3-5-haiku": (0.80, 4.00),
    "claude-3-haiku": (0.25, 1.25),
    "claude-3-5-sonnet": (3.00, 15.00),
    "claude-sonnet-4": (3.00, 15.00),
    "claude-opus-4": (15.00, 75.00),
}


def compute_cost_usd(model: str, input_tokens: int, output_tokens: int) -> float:
    """Compute a non-negative USD cost from measured token counts."""
    inp = max(0, int(input_tokens or 0))
    out = max(0, int(output_tokens or 0))
    name = (model or "").strip().lower()
    rates = _PRICES_PER_MILLION.get(name)
    if rates is None:
        for candidate, candidate_rates in sorted(
            _PRICES_PER_MILLION.items(), key=lambda item: -len(item[0])
        ):
            if name.startswith(candidate):
                rates = candidate_rates
                break
    if rates is None:
        return 0.0
    in_rate, out_rate = rates
    return round((inp * in_rate + out * out_rate) / 1_000_000, 8)
