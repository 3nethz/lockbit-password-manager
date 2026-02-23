"""
Shared constants and helpers for tests.
"""

from password_record import PasswordRecord

# ── Shared constant ───────────────────────────────────────────────────────────

STRONG_PASSWORD: str = "TestP@ssw0rd123!"   # score ≥ 3, passes _check_password_strength


# ── PasswordRecord helpers ────────────────────────────────────────────────────

def make_record(
    title: str = "GitHub",
    username: str = "alice",
    password: str = "super$ecret1A",
) -> PasswordRecord:
    """Factory helper for creating PasswordRecord instances in tests."""
    return PasswordRecord(
        title=title,
        username=username,
        password=password,
        url="https://github.com",
        notes="test note",
    )
