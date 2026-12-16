"""Authentication primitives: domain allow-list, Argon2id + pepper, password policy, tokens, TOTP."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet
from email_validator import EmailNotValidError, validate_email

from .config import Settings

# OWASP-recommended Argon2id baseline: 19 MiB memory, 2 iterations, 1 lane (raised to 64 MiB / 3 here).
_hasher = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=1, hash_len=32, salt_len=16)

# A real hash of a random value, used to equalise timing when the account does not exist.
DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


class EmailRejected(ValueError):
    pass


def normalise_email(raw: str, settings: Settings) -> str:
    """Return the canonical address, or raise EmailRejected.

    Only the exact domain is accepted: no sub-domains, no look-alikes, no display names.
    """
    if not raw or len(raw) > 254:
        raise EmailRejected("Enter your official email address.")
    candidate = raw.strip()
    if any(c in candidate for c in " <>\"',;()[]\\") or candidate.count("@") != 1:
        raise EmailRejected("Enter your official email address.")
    try:
        parsed = validate_email(candidate, check_deliverability=False, allow_smtputf8=False)
    except EmailNotValidError:
        raise EmailRejected("Enter your official email address.") from None
    local, domain = parsed.local_part, parsed.domain.lower()
    if domain != settings.allowed_email_domain.lower():
        raise EmailRejected(f"Only @{settings.allowed_email_domain} addresses are allowed.")
    return f"{local.lower()}@{domain}"


def _peppered(password: str, settings: Settings) -> bytes:
    pepper = settings.password_pepper.get_secret_value().encode()
    return hmac.new(pepper, password.encode("utf-8"), hashlib.sha256).digest()


def hash_password(password: str, settings: Settings) -> str:
    return _hasher.hash(_peppered(password, settings).hex())


def verify_password(password: str, stored: str | None, settings: Settings) -> bool:
    """Constant-ish time: always performs one Argon2 verification, even for unknown users."""
    target = stored or DUMMY_HASH
    try:
        ok = _hasher.verify(target, _peppered(password, settings).hex())
    except (VerificationError, InvalidHashError):
        ok = False
    return ok and stored is not None


def needs_rehash(stored: str) -> bool:
    return _hasher.check_needs_rehash(stored)


_COMMON = {"password", "123456", "qwerty", "letmein", "welcome", "salasar", "leadbox", "admin"}


def password_problems(password: str, email: str, settings: Settings) -> list[str]:
    """Return a list of reasons the password is rejected (empty list = acceptable)."""
    problems: list[str] = []
    if len(password) < settings.min_password_length:
        problems.append(f"Use at least {settings.min_password_length} characters.")
    if len(password) > 128:
        problems.append("Use at most 128 characters.")
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 3:
        problems.append("Mix at least three of: lower case, upper case, numbers, symbols.")
    low = password.lower().translate(str.maketrans("0134578@$!", "oleatbsasi"))  # undo leetspeak
    local = email.split("@")[0].lower()
    if (local and len(local) >= 3 and local in low) or any(w in low for w in _COMMON):
        problems.append("Do not use your name, email or common words.")
    if re.search(r"(.)\1{3,}", password):
        problems.append("Avoid repeating the same character.")
    return problems


def new_token() -> tuple[str, str]:
    """Return (token to send to the user, SHA-256 hash to store)."""
    token = secrets.token_urlsafe(32)
    return token, hash_token(token)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# --- TOTP (authenticator app) -------------------------------------------------
def encrypt_secret(plain: str, settings: Settings) -> str:
    return Fernet(settings.totp_encryption_key.get_secret_value().encode()).encrypt(plain.encode()).decode()


def decrypt_secret(token: str, settings: Settings) -> str:
    return Fernet(settings.totp_encryption_key.get_secret_value().encode()).decrypt(token.encode()).decode()


def new_totp_secret() -> str:
    return pyotp.random_base32()


def verify_totp(secret: str, code: str) -> bool:
    return bool(re.fullmatch(r"\d{6}", code or "")) and pyotp.TOTP(secret).verify(code, valid_window=1)
