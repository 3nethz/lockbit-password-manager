class PasswordRecord:
    def __init__(
            self, 
            title:str,
            username:str,
            password:str,
            url:str = None,
            notes:str = None,
            record_id:int = None
    ):
        
        self.id = record_id
        self.title = title
        self.username = username
        self.password = password
        self.url = url
        self.notes = notes

    def to_dict(self) -> 'dict':
        """Converts an object instance into a dictionary"""
        return {
            'id': self.id,
            'title': self.title,
            'username': self.username,
            'password': self.password,
            'url': self.url,
            'notes': self.notes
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
            record_id = data.get('id')
        )

        