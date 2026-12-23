"""REX integration service (issue #92): outbound integrations.

Outbound webhooks and ticketing, gated by the PC 3 security gateway (#56)
and scoped per project (rule 10). Secrets are vault references (ADR-0015),
never values in config or payloads. See ``config`` and ``dispatcher``.
"""
