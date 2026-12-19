"""Generate unsaved passwords with operating-system randomness."""
import secrets
import string


def generate_password(length=24, numbers=True, specials=True):
    """Include both letter cases and every selected optional character class."""
    if isinstance(length, bool) or not isinstance(length, int):
        raise TypeError("Password length must be an integer from 8 to 128")
    if not 8 <= length <= 128:
        raise ValueError("Password length must be an integer from 8 to 128")
    if not isinstance(numbers, bool) or not isinstance(specials, bool):
        raise TypeError("Numbers and special characters must be true or false")
    # Seed every required class, then fill from the selected alphabet.
    groups = [string.ascii_lowercase, string.ascii_uppercase]
    if numbers:
        groups.append(string.digits)
    if specials:
        groups.append(string.punctuation)
    alphabet = "".join(groups)
    characters = [secrets.choice(group) for group in groups]
    characters.extend(secrets.choice(alphabet) for _ in range(length - len(characters)))
    # Randomize required-character positions with the same secure entropy source.
    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)
