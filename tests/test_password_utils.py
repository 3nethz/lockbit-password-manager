"""
Tests for password_utils.py

Covers:
    - generate_password()   – length, character sets, uniqueness, error path
    - CharacterSet          – key lookup, get_all, valid_keys
    - check_password_strength() – score, strength labels, feedback messages
"""

from __future__ import annotations

import pytest

from password_utils import (
    SAFE_PUNCTUATION,
    CharacterSet,
    PasswordGenerationError,
    PasswordStrengthResult,
    check_password_strength,
    generate_password,
)


# ═════════════════════════════════════════════════════════════════════════════
# generate_password
# ═════════════════════════════════════════════════════════════════════════════

class TestGeneratePassword:

    def test_default_length(self):
        # Arrange / Act
        password = generate_password(16)
        # Assert
        assert len(password) == 16

    def test_custom_length(self):
        # Arrange / Act
        password = generate_password(24)
        # Assert
        assert len(password) == 24

    def test_lowercase_only(self):
        # Arrange / Act
        password = generate_password(12, "1")
        # Assert
        assert all(c in CharacterSet.LOWERCASE for c in password)

    def test_uppercase_only(self):
        # Arrange / Act
        password = generate_password(12, "2")
        # Assert
        assert all(c in CharacterSet.UPPERCASE for c in password)

    def test_digits_only(self):
        # Arrange / Act
        password = generate_password(12, "3")
        # Assert
        assert all(c.isdigit() for c in password)

    def test_punctuation_only(self):
        # Arrange / Act
        password = generate_password(12, "4")
        # Assert
        assert all(c in SAFE_PUNCTUATION for c in password)

    def test_all_char_sets_length_and_pool(self):
        # Arrange / Act
        password = generate_password(20, "1", "2", "3", "4")
        full_pool = (
            CharacterSet.LOWERCASE + CharacterSet.UPPERCASE
            + CharacterSet.DIGITS + CharacterSet.PUNCTUATION
        )
        # Assert
        assert len(password) == 20
        assert all(c in full_pool for c in password)

    def test_guarantees_one_char_per_requested_set(self):
        # Arrange + Act: 100 iterations for probabilistic certainty
        for _ in range(100):
            password = generate_password(12, "1", "2", "3")
            # Assert
            assert any(c in CharacterSet.LOWERCASE for c in password)
            assert any(c in CharacterSet.UPPERCASE for c in password)
            assert any(c.isdigit() for c in password)

    def test_length_too_short_for_selected_sets_raises(self):
        # Arrange: 4 sets need at least 4 chars; request only 3
        with pytest.raises(PasswordGenerationError):
            generate_password(3, "1", "2", "3", "4")

    def test_no_choices_uses_all_sets(self):
        # Arrange / Act
        password = generate_password(20)
        full_pool = CharacterSet.get_all()
        # Assert
        assert len(password) == 20
        assert all(c in full_pool for c in password)

    def test_returns_string(self):
        # Arrange / Act
        password = generate_password(10, "1")
        # Assert
        assert isinstance(password, str)

    def test_two_passwords_are_unique(self):
        # Arrange + Act
        p1 = generate_password(20, "1", "2", "3", "4")
        p2 = generate_password(20, "1", "2", "3", "4")
        # Assert: astronomically unlikely to collide
        assert p1 != p2


# ═════════════════════════════════════════════════════════════════════════════
# CharacterSet
# ═════════════════════════════════════════════════════════════════════════════

class TestCharacterSet:

    def test_get_key_1_returns_lowercase(self):
        # Arrange / Act
        result = CharacterSet.get("1")
        # Assert
        assert result == CharacterSet.LOWERCASE

    def test_get_key_4_returns_punctuation(self):
        # Arrange / Act
        result = CharacterSet.get("4")
        # Assert
        assert result == SAFE_PUNCTUATION

    def test_get_invalid_key_returns_none(self):
        # Arrange / Act
        result = CharacterSet.get("99")
        # Assert
        assert result is None

    def test_get_all_contains_every_character_type(self):
        # Arrange / Act
        all_chars = CharacterSet.get_all()
        # Assert
        assert "a" in all_chars    # lowercase
        assert "A" in all_chars    # uppercase
        assert "0" in all_chars    # digit
        assert "!" in all_chars    # punctuation

    def test_valid_keys_returns_correct_set(self):
        # Arrange / Act
        keys = CharacterSet.valid_keys()
        # Assert
        assert keys == {"1", "2", "3", "4"}


# ═════════════════════════════════════════════════════════════════════════════
# check_password_strength
# ═════════════════════════════════════════════════════════════════════════════

class TestCheckPasswordStrength:

    def test_returns_password_strength_result_instance(self):
        # Arrange / Act
        result = check_password_strength("Abc123!")
        # Assert
        assert isinstance(result, PasswordStrengthResult)

    def test_score_within_valid_range(self):
        # Arrange / Act
        result = check_password_strength("Abc123!@#")
        # Assert
        assert 0 <= result.score <= 6

    def test_weak_short_password(self):
        # Arrange: very short, simple password
        result = check_password_strength("abc")
        # Assert
        assert result.strength == "Weak"
        assert result.score < 3

    def test_moderate_password(self):
        # Arrange: 8 chars, lower+upper+digit, no special → Moderate
        result = check_password_strength("abcABC12")
        # Assert
        assert result.strength == "Moderate"

    def test_strong_password(self):
        # Arrange: long, all character types
        result = check_password_strength("SecureP@ss1234!")
        # Assert
        assert result.strength == "Strong"
        assert result.score >= 5

    def test_perfect_score_no_feedback(self):
        # Arrange: long password with all four character types
        result = check_password_strength("Xk9!mP2$vL5@nQ8*")
        # Assert
        assert result.score == 6
        assert result.strength == "Strong"
        assert result.feedback == []

    def test_feedback_too_short(self):
        # Arrange / Act
        result = check_password_strength("ab1")
        # Assert
        assert any("short" in f.lower() for f in result.feedback)

    def test_feedback_no_uppercase(self):
        # Arrange / Act
        result = check_password_strength("abcdefgh1!")
        # Assert
        assert any("capital" in f.lower() for f in result.feedback)

    def test_feedback_no_lowercase(self):
        # Arrange / Act
        result = check_password_strength("ABCDEFGH1!")
        # Assert
        assert any("lowercase" in f.lower() for f in result.feedback)

    def test_feedback_no_digits(self):
        # Arrange / Act
        result = check_password_strength("abcABCdef!")
        # Assert
        assert any("number" in f.lower() for f in result.feedback)

    def test_feedback_no_special_chars(self):
        # Arrange / Act
        result = check_password_strength("abcABC123")
        # Assert
        assert any("special" in f.lower() for f in result.feedback)
