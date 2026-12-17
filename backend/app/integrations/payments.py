"""Payment provider interface.

No provider is enabled in this deployment. Checkout endpoints must surface an
explicit NOT_CONFIGURED error instead of pretending a purchase succeeded.
"""

from __future__ import annotations

from typing import Protocol

from app.errors import NotConfiguredError


class PaymentProvider(Protocol):
    def create_checkout(self, *, organization_id: str, plan_code: str, success_url: str) -> dict[str, object]: ...


class UnconfiguredPaymentProvider:
    def create_checkout(self, *, organization_id: str, plan_code: str, success_url: str) -> dict[str, object]:
        raise NotConfiguredError(
            "No payment provider is configured; contact a platform administrator",
            code="NOT_CONFIGURED",
        )


def get_payment_provider() -> PaymentProvider:
    return UnconfiguredPaymentProvider()
