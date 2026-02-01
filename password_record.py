import datetime import datetime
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
            'created_at': self.created_at,
            'last_modified_at': self.last_modified_at
        }
    
    @classmethod
    def from_dict(cls, data:dict) -> 'PasswordRecord':
        """Creates a PasswordRecord instance from dictionary."""
        return cls(
            title = data.get('title'),
            username = data.get('username'),
            password = data.get('password'),
            url = data.get('url'),
            notes = data.get('notes'),
            created_at=data.get('created_at'),
            last_modified_at=data.get('last_modified_at'),
            record_id = data.get('id')
        )

        