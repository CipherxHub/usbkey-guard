r"""A rough check for passphrases that are easy to guess.

It only warns. The stick's random secret protects the vault while the stick is
safe; the passphrase is what is left if the stick and the vault are both stolen.
"""
import re

_COMMON = {
    "password", "passwort", "passw0rd", "p@ssword", "p@ssw0rd", "qwerty", "qwertz",
    "azerty", "letmein", "welcome", "admin", "administrator", "iloveyou", "monkey",
    "dragon", "football", "sunshine", "princess", "secret", "changeme", "abc",
    "usbkey", "vault",
}
_ROWS = ("abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfghjklzxcvbnm",
         "qwertzuiopasdfghjklyxcvbnm", "01234567890")


def weakness(passphrase: str) -> str:
    """Why this passphrase is weak, or an empty string."""
    text = passphrase.lower()
    if len(text) < 8:
        return "it is shorter than 8 characters"
    if len(set(text)) < 5:
        return "it uses very few different characters"
    if any(text in row or text in row[::-1] for row in _ROWS):
        return "it is a keyboard or number sequence"
    if re.sub(r"[\d\W_]+$", "", text) in _COMMON:
        return "it is a common password"
    if text.isdigit() and len(text) < 12:
        return "it is a short number"
    return ""
