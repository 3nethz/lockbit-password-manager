"""Password record model for secure credential management.

This module defines the :class:`PasswordRecord` dataclass, which represents
a single stored credential entry. It handles serialization to/from plain
dictionaries (suitable for JSON or SQLite storage) and datetime parsing
across multiple formats.

Example::

    record = PasswordRecord(title="GitHub", username="alice", password="s3cr3t")
    data = record.to_dict()
    restored = PasswordRecord.from_dict(data)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

__all__ = ["PasswordRecord"]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_SQLITE_DT_FORMAT = "%Y-%m-%d %H:%M:%S"
_URL_ALIASES = ("url", "URL")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _now_naive() -> datetime:
    """Return the current local time as a timezone-naive datetime."""
    return datetime.now()


def _parse_datetime(value: Any) -> Optional[datetime]:
    """Convert a database or JSON value into a naive local datetime.

    Supports datetime objects, ISO 8601 strings (with or without
    microseconds), and the SQLite ``CURRENT_TIMESTAMP`` format
    (``YYYY-MM-DD HH:MM:SS``).

    Args:
        value: The raw value to parse.  Anything other than a
            :class:`datetime` or :class:`str` is silently ignored.

    Returns:
        A timezone-naive local :class:`datetime`, or ``None`` if *value*
        cannot be parsed.
    """
    if isinstance(value, datetime):
        return value

    if not isinstance(value, str):
        return None

    dt = _parse_datetime_string(value)
    if dt is None:
        return None

    return _normalize_to_local_naive(dt)


def _parse_datetime_string(value: str) -> Optional[datetime]:
    """Attempt to parse *value* using ISO 8601 then the SQLite format.

    Args:
        value: A string representation of a datetime.

    Returns:
        A parsed :class:`datetime` (possibly timezone-aware), or ``None``.
    """
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        pass

    try:
        return datetime.strptime(value, _SQLITE_DT_FORMAT)
    except ValueError:
        return None


def _normalize_to_local_naive(dt: datetime) -> datetime:
    """Convert *dt* to local time and strip timezone info.

    Timezone-naive values are assumed to originate from SQLite's
    ``CURRENT_TIMESTAMP``, which stores UTC, so UTC is applied before
    conversion.

    Args:
        dt: The datetime to normalize.

    Returns:
        A timezone-naive local :class:`datetime`.
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone().replace(tzinfo=None)


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------

@dataclass
class PasswordRecord:
    """A single stored credential entry.

    Attributes:
        title: Human-readable label for the credential (e.g. ``"GitHub"``).
        username: The account username or email address.
        password: The plaintext password (encrypt before persisting).
        url: Optional URL associated with the credential.
        notes: Optional free-form notes.
        created_at: When the record was first created (local, naive).
        last_modified_at: When the record was last changed (local, naive).
        id: Optional database primary key.
    """

    title: str
    username: str
    password: str
    url: Optional[str] = None
    notes: Optional[str] = None
    created_at: datetime = field(default_factory=_now_naive)
    last_modified_at: Optional[datetime] = None
    id: Optional[int] = None  # noqa: A003 – mirrors DB column name

    def __post_init__(self) -> None:
        """Coerce datetime fields and set ``last_modified_at`` default."""
        self.created_at = _parse_datetime(self.created_at) or _now_naive()
        self.last_modified_at = (
            _parse_datetime(self.last_modified_at) or self.created_at
        )

    # ------------------------------------------------------------------
    # Serialization
    # ------------------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Serialize the record to a JSON-safe dictionary.

        Returns:
            A plain :class:`dict` with all fields; datetime values are
            ISO 8601 strings, absent datetimes are ``None``.
        """
        return {
            "id": self.id,
            "title": self.title,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "notes": self.notes,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_modified_at": (
                self.last_modified_at.isoformat() if self.last_modified_at else None
            ),
        }

    # ------------------------------------------------------------------
    # Deserialization
    # ------------------------------------------------------------------

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PasswordRecord:
        """Construct a :class:`PasswordRecord` from a plain dictionary.

        Accepts both ``"url"`` and ``"URL"`` keys for compatibility with
        common CSV exports.

        Args:
            data: A mapping that contains at minimum ``title``,
                ``username``, and ``password`` keys.

        Returns:
            A fully initialised :class:`PasswordRecord`.
        """
        url = next((data[k] for k in _URL_ALIASES if data.get(k)), None)
        return cls(
            title=data.get("title"),
            username=data.get("username"),
            password=data.get("password"),
            url=url,
            notes=data.get("notes"),
            created_at=data.get("created_at"),
            last_modified_at=data.get("last_modified_at"),
            id=data.get("id"),
        )

    # ------------------------------------------------------------------
    # Mutation helpers
    # ------------------------------------------------------------------

    def mark_modified(self) -> None:
        """Set ``last_modified_at`` to the current local time."""
        self.last_modified_at = _now_naive()