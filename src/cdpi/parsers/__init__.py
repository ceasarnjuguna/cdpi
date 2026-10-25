class UnsupportedPolicyError(ValueError):
    """Native policy syntax is malformed or outside exact CPM support.

    Callers must report a parser/unsupported outcome, never a clean verdict.
    """
