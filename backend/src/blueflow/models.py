"""The models a user may pick (UI v2 T1): a closed allowlist, haiku by default.

Both the phase agents and the chat take their model from here, so a client can
never put an arbitrary model string (and its cost) on the command line of the
Claude CLI. Evaluation after T8 (odd L59) made haiku the default.
"""

from __future__ import annotations

from typing import Any, Literal, get_args

ModelName = Literal["haiku", "sonnet", "opus"]
ALLOWED_MODELS: tuple[str, ...] = get_args(ModelName)
DEFAULT_MODEL: ModelName = "haiku"


def validate_model(name: Any) -> str:
    """Return ``name`` when it is exactly one of the allowed models; raise ``ValueError`` otherwise."""
    if isinstance(name, str) and name in ALLOWED_MODELS:
        return name
    raise ValueError(f"model must be one of {', '.join(ALLOWED_MODELS)}")
