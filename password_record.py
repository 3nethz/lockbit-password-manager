from datetime import datetime, timezone
from typing import Optional
class PasswordRecord:
    def __init__(
        self,
        title: str,
        username: str,
        password: str,
        url: Optional[str] = None,
        notes: Optional[str] = None,
        created_at: Optional[datetime] = None,
        last_modified_at: Optional[datetime] = None,
        record_id: Optional[int] = None
    ):
        self.id = record_id
        self.title = title
        self.username = username
        self.password = password
        self.url = url
        self.notes = notes

        now = datetime.now()
        self.created_at = self._parse_datetime(created_at) or now
        self.last_modified_at = self._parse_datetime(last_modified_at) or self.created_at

    # ---------------------------------------------------
    # Serialization
    # ---------------------------------------------------

    def to_dict(self) -> dict:
        """Convert instance into dictionary (JSON safe)."""
        return {
            "id": self.id,
            "title": self.title,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "notes": self.notes,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_modified_at": self.last_modified_at.isoformat() if self.last_modified_at else None,
        }

    # ---------------------------------------------------
    # Deserialization
    # ---------------------------------------------------

    @staticmethod
    def _parse_datetime(value) -> Optional[datetime]:
        """
        Convert database or JSON value into naive local datetime.

        Supports:
        - datetime objects
        - ISO strings (with or without microseconds)
        - SQLite 'YYYY-MM-DD HH:MM:SS'
        """
        if isinstance(value, datetime):
            return value

        if isinstance(value, str):
            # Try ISO first
            try:
                dt = datetime.fromisoformat(value)
            except ValueError:
                try:
                    dt = datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
                except ValueError:
                    return None

            # If no timezone info → assume UTC (SQLite CURRENT_TIMESTAMP)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)

            # Convert to local time and drop tzinfo
            local_dt = dt.astimezone()
            return local_dt.replace(tzinfo=None)

        return None

    @classmethod
    def from_dict(cls, data: dict) -> "PasswordRecord":
        """Create PasswordRecord instance from dictionary."""
        return cls(
            title=data.get("title"),
            username=data.get("username"),
            password=data.get("password"),
            url=data.get("url") or data.get("URL"),
            notes=data.get("notes"),
            created_at=data.get("created_at"),
            last_modified_at=data.get("last_modified_at"),
            record_id=data.get("id"),
        )

    # ---------------------------------------------------
    # Utility
    # ---------------------------------------------------

    def mark_modified(self):
        """Update last_modified_at to current time."""
        self.last_modified_at = datetime.now()

