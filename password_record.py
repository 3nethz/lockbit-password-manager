from datetime import datetime, timezone

class PasswordRecord:
    def __init__(
            self, 
            title:str,
            username:str,
            password:str,
            url:str = None,
            notes:str = None,
            created_at = None,
            last_modified_at = None,
            record_id:int = None
    ):
        
        self.id = record_id
        self.title = title
        self.username = username
        self.password = password
        self.url = url
        self.notes = notes

        self.created_at = created_at or datetime.now()
        self.last_modified_at = last_modified_at or self.created_at

    def to_dict(self) -> 'dict':
        """Converts an object instance into a dictionary"""
        return {
            'id': self.id,
            'title': self.title,
            'username': self.username,
            'password': self.password,
            'url': self.url,
            'notes': self.notes,
            # when serializing we convert datetime objects to ISO strings
            'created_at': self.created_at.isoformat() if isinstance(self.created_at, datetime) else self.created_at,
            'last_modified_at': self.last_modified_at.isoformat() if isinstance(self.last_modified_at, datetime) else self.last_modified_at
        }
    
    @staticmethod
    def _parse_datetime(value):
        """Convert a value from the database or JSON into a datetime.

        SQLite stores ``CURRENT_TIMESTAMP`` in UTC as a text string.  When
        we pull the data back out the raw string is parsed into a naive
        ``datetime``.  That naive object therefore represents a UTC
        instant; clients expect local time, so we convert it immediately
        and then drop the timezone information.

        This helper also handles ISO-formatted strings produced by
        :meth:`to_dict` and will return ``datetime`` instances unchanged.
        """
        if isinstance(value, datetime):
            # assume already correct local/naive datetime
            return value
        if isinstance(value, str):
            for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
                try:
                    dt = datetime.strptime(value, fmt)
                    # interpret as UTC then convert to local and discard tzinfo
                    local = dt.replace(tzinfo=timezone.utc).astimezone(tz=None)
                    return local.replace(tzinfo=None)
                except ValueError:
                    continue
        return value

    @classmethod
    def from_dict(cls, data:dict) -> 'PasswordRecord':
        """Creates a PasswordRecord instance from dictionary."""
        created = cls._parse_datetime(data.get('created_at'))
        modified = cls._parse_datetime(data.get('last_modified_at'))
        # some databases use uppercase column names (URL) so fall back as needed
        url_val = data.get('url') if 'url' in data else data.get('URL')
        return cls(
            title = data.get('title'),
            username = data.get('username'),
            password = data.get('password'),
            url=url_val,
            notes = data.get('notes'),
            created_at=created,
            last_modified_at=modified,
            record_id = data.get('id')
        )

        