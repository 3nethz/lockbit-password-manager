import secrets
import string

def generate_password(length=16, *choices:str):
    """
    Generate a strong password from given choices
    
    Args:
        length(int): length of the generated password
        choices(str): character type selections - "1" lowercase, "2" uppercase, "3" digits, "4" punctuation
    """
    alphabet = ''
    actions = {
        "1": lambda x : x + string.ascii_lowercase,
        "2": lambda x : x + string.ascii_uppercase,
        "3": lambda x : x + string.digits,
        "4": lambda x : x + string.punctuation
    }

    selected = []
    for choice in set(choices):
        if choice in actions:
            alphabet = actions[choice](alphabet)
            selected.append(secrets.choice(actions[choice]('')))

    if not alphabet:
        alphabet = string.ascii_letters + string.digits + string.punctuation

    remaining = length - len(selected)
    selected += [secrets.choice(alphabet) for _ in range(remaining)]

    # Shuffle to avoid pattern
    secrets.SystemRandom().shuffle(selected)
    return ''.join(selected)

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

    if any(c in string.punctuation for c in password):
        score += 1
    else:
        feedback.append("Add special characters")

    if score <= 2:
        strength = "Weak"
    elif score <= 4:
        strength = "Moderate"
    else:
        strength = "Strong"

    return {
        "score": score,
        "strength": strength,
        "feedback": feedback
    }
    


res = check_password_strength("JHKJ213asdsaH!@#*@!&#1231")
print(res)