import secrets
import string

SAFE_PUNCT = "!@#$%^&*-_=+?"

CHARSETS = {
    "1": string.ascii_lowercase,
    "2": string.ascii_uppercase,
    "3": string.digits,
    "4": SAFE_PUNCT
}

def generate_password(length=16, *choices:str):
    """
    Generate a strong password from given choices
    
    Args:
        length(int): length of the generated password
        choices(str): character type selections - "1" lowercase, "2" uppercase, "3" digits, "4" punctuation
    """
    alphabet = ""
    selected = []

    for choice in set(choices):
        if choice in CHARSETS:
            chars = CHARSETS[choice]
            alphabet += chars
            selected.append(secrets.choice(chars))

    if not alphabet:
        alphabet = "".join(CHARSETS.values())

    if length < len(selected):
        raise ValueError("Length too small for selected character groups")

    remaining = length - len(selected)
    selected.extend(secrets.choice(alphabet) for _ in range(remaining))

    secrets.SystemRandom().shuffle(selected)
    return "".join(selected)

def check_password_strength(password: str) -> dict:
    """
    Checks the strength of password and returns score, strength and feedback
    
    Args:
        password (str): The password to evaluate.

    Returns:
        dict: A dictionary containing:
            - score (int): Password strength score.
            - strength (str): Strength level ("Weak", "Moderate", "Strong").
            - feedback (list[str]): Suggestions to improve the password.
    """
    score = 0
    feedback = []

    if len(password) >= 8:
        score += 1
    else:
        feedback.append("Too short (minimum 8 characters)")

    if len(password) >= 12:
        score += 1
    else:
        feedback.append("Consider using at least 12 characters for better security")

    if any(c.isupper() for c in password):
        score += 1
    else:
        feedback.append("Add capital letters")

    if any(c.islower() for c in password):
        score += 1
    else:
        feedback.append("Add lowercase letters")

    if any(c.isdigit() for c in password):
        score += 1
    else:
        feedback.append("Add numbers")

    if any(c in SAFE_PUNCT for c in password):
        score += 1
    else:
        feedback.append("Add special characters")

    if score >= 5 and len(password) >= 12:
        strength = "Strong"
    elif score >= 3:
        strength = "Moderate"
    else:
        strength = "Weak"

    return {
        "score": score,
        "strength": strength,
        "feedback": feedback
    }
    
