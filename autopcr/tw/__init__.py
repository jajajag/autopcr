def install() -> None:
    """Install the Taiwan overlay hooks (idempotent)."""
    from . import hooks

    hooks.install()
