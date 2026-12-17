"""SentinelX restricted scanning engine.

This package is standalone: it has no imports from ``backend`` or ``frontend`` and
is the only code allowed to talk to the authorization gate and the egress proxy.
Network access to targets is always mediated by ``scanner.egress.proxy``.
"""

__version__ = "1.0.0"
