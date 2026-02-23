"""
Password generation and strength assessment module.

This module provides utilities for generating cryptographically secure passwords
and evaluating their strength based on multiple criteria including length,
character variety, and complexity.

Example:
   >>> from password_utils import generate_password, check_password_strength
   >>> pwd = generate_password(16, "1", "2", "3", "4")
   >>> result = check_password_strength(pwd)
   >>> print(result["strength"])
   'Strong'

Attributes:
   SAFE_PUNCTUATION: String of safe special characters for password generation.
   MIN_PASSWORD_LENGTH: Minimum recommended password length.
   STRONG_PASSWORD_LENGTH: Length threshold for strong passwords.
"""

import secrets
import string
from dataclasses import dataclass
from typing import List, Optional, Set, Union

__all__ = [
   "SAFE_PUNCTUATION",
   "MIN_PASSWORD_LENGTH",
   "STRONG_PASSWORD_LENGTH",
   "CharacterSet",
   "PasswordStrengthResult",
   "generate_password",
   "check_password_strength",
]


# =============================================================================
# CONSTANTS
# =============================================================================

SAFE_PUNCTUATION: str = "!@#$%^&*-_=+?"
MIN_PASSWORD_LENGTH: int = 8
STRONG_PASSWORD_LENGTH: int = 12
MAX_SCORE: int = 6


class CharacterSet:
   """Character set constants for password generation."""

   LOWERCASE: str = string.ascii_lowercase
   UPPERCASE: str = string.ascii_uppercase
   DIGITS: str = string.digits
   PUNCTUATION: str = SAFE_PUNCTUATION

   _MAPPING: dict[str, str] = {
       "1": LOWERCASE,
       "2": UPPERCASE,
       "3": DIGITS,
       "4": PUNCTUATION,
   }

   @classmethod
   def get(cls, key: str) -> Optional[str]:
       """Retrieve character set by key."""
       return cls._MAPPING.get(key)

   @classmethod
   def get_all(cls) -> str:
       """Retrieve all character sets combined."""
       return "".join(cls._MAPPING.values())

   @classmethod
   def valid_keys(cls) -> Set[str]:
       """Return set of valid character set keys."""
       return set(cls._MAPPING.keys())


# =============================================================================
# DATA CLASSES
# =============================================================================

@dataclass(frozen=True)
class PasswordStrengthResult:
   """
   Immutable container for password strength evaluation results.

   Attributes:
       score: Numerical strength score (0-6).
       strength: Categorical strength level ("Weak", "Moderate", "Strong").
       feedback: List of improvement suggestions.
   """

   score: int
   strength: str
   feedback: List[str]


# =============================================================================
# EXCEPTIONS
# =============================================================================


class PasswordGenerationError(ValueError):
   """Raised when password generation parameters are invalid."""

   pass


# =============================================================================
# PASSWORD GENERATION
# =============================================================================


def _build_character_pool(choices: tuple[str, ...]) -> tuple[str, List[str]]:
   """
   Build character pool and ensure minimum character type coverage.

   Args:
       choices: Tuple of character set selection keys.

   Returns:
       Tuple containing:
           - Combined character alphabet string
           - List of initially selected characters (one per chosen set)
   """
   alphabet = ""
   selected: List[str] = []
   unique_choices = set(choices)

   for choice in unique_choices:
       chars = CharacterSet.get(choice)
       if chars is not None:
           alphabet += chars
           selected.append(secrets.choice(chars))

   return alphabet, selected


def _validate_length(length: int, min_required: int) -> None:
   """
   Validate that requested length accommodates minimum requirements.

   Args:
       length: Requested password length.
       min_required: Minimum characters required from selected sets.

   Raises:
       PasswordGenerationError: If length is insufficient.
   """
   if length < min_required:
       raise PasswordGenerationError(
           f"Length ({length}) too small for selected character groups "
           f"(minimum {min_required} required)"
       )


def _generate_remaining_chars(alphabet: str, count: int) -> List[str]:
   """
   Generate remaining random characters from alphabet.

   Args:
       alphabet: String of allowed characters.
       count: Number of characters to generate.

   Returns:
       List of randomly selected characters.
   """
   return [secrets.choice(alphabet) for _ in range(count)]


def _shuffle_password(chars: List[str]) -> str:
   """
   Cryptographically shuffle character list and join into string.

   Args:
       chars: List of characters to shuffle and join.

   Returns:
       Shuffled password string.
   """
   shuffled = chars.copy()
   secrets.SystemRandom().shuffle(shuffled)
   return "".join(shuffled)


def generate_password(
   length: int = 16, *choices: str
) -> str:
   """
   Generate a cryptographically secure password with guaranteed character diversity.

   Ensures at least one character from each selected character set is included,
   then fills remaining length with random selections from the combined pool.

   Args:
       length: Total length of the generated password. Defaults to 16.
       choices: Character type selection keys:
           - "1": Lowercase letters (a-z)
           - "2": Uppercase letters (A-Z)
           - "3": Digits (0-9)
           - "4": Safe punctuation (!@#$%^&*-_=+?)
           If no choices provided, uses all character sets.

   Returns:
       Cryptographically secure random password string.

   Raises:
       PasswordGenerationError: If length is insufficient for selected character sets.

   Example:
       >>> generate_password(12, "1", "2", "3")  # Lower, upper, digits
       'aB3dE5fGh1Jk'
       >>> generate_password(20)  # All character types
       'xK9#mP2$vL5@nQ8*wR4'
   """
   alphabet, selected = _build_character_pool(choices)

   if not alphabet:
       alphabet = CharacterSet.get_all()

   _validate_length(length, len(selected))

   remaining_count = length - len(selected)
   selected.extend(_generate_remaining_chars(alphabet, remaining_count))

   return _shuffle_password(selected)


# =============================================================================
# PASSWORD STRENGTH CHECKING
# =============================================================================


def _calculate_length_score(password: str) -> tuple[int, List[str]]:
   """
   Calculate score component based on password length.

   Args:
       password: Password to evaluate.

   Returns:
       Tuple of (score_contribution, feedback_messages).
   """
   score = 0
   feedback: List[str] = []

   if len(password) >= MIN_PASSWORD_LENGTH:
       score += 1
   else:
       feedback.append(f"Too short (minimum {MIN_PASSWORD_LENGTH} characters)")

   if len(password) >= STRONG_PASSWORD_LENGTH:
       score += 1
   else:
       feedback.append(
           f"Consider using at least {STRONG_PASSWORD_LENGTH} characters "
           "for better security"
       )

   return score, feedback


def _calculate_character_diversity_score(password: str) -> tuple[int, List[str]]:
   """
   Calculate score component based on character type diversity.

   Args:
       password: Password to evaluate.

   Returns:
       Tuple of (score_contribution, feedback_messages).
   """
   score = 0
   feedback: List[str] = []

   checks = [
       (str.isupper, "Add capital letters"),
       (str.islower, "Add lowercase letters"),
       (str.isdigit, "Add numbers"),
       (lambda c: c in SAFE_PUNCTUATION, "Add special characters"),
   ]

   for check_func, message in checks:
       if any(check_func(c) for c in password):
           score += 1
       else:
           feedback.append(message)

   return score, feedback


def _determine_strength_level(score: int, length: int) -> str:
   """
   Determine categorical strength level from score and length.

   Args:
       score: Numerical strength score.
       length: Password length.

   Returns:
       Strength category: "Weak", "Moderate", or "Strong".
   """
   if score >= 5 and length >= STRONG_PASSWORD_LENGTH:
       return "Strong"
   elif score >= 3:
       return "Moderate"
   else:
       return "Weak"


def check_password_strength(password: str) -> PasswordStrengthResult:
   """
   Evaluate password strength across multiple security criteria.

   Assesses length, character diversity (uppercase, lowercase, digits,
   special characters), and provides actionable improvement feedback.

   Args:
       password: The password string to evaluate.

   Returns:
       PasswordStrengthResult containing score, strength category, and feedback.

   Example:
       >>> result = check_password_strength("Hello1")
       >>> result.score
       3
       >>> result.strength
       'Weak'
       >>> "Too short" in result.feedback
       True
   """
   length_score, length_feedback = _calculate_length_score(password)
   diversity_score, diversity_feedback = _calculate_character_diversity_score(password)

   total_score = length_score + diversity_score
   all_feedback = length_feedback + diversity_feedback
   strength = _determine_strength_level(total_score, len(password))

   return PasswordStrengthResult(
       score=total_score,
       strength=strength,
       feedback=all_feedback
   )