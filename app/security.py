"""Password hashing context shared by routes and bootstrap commands."""

from passlib.context import CryptContext

# bcrypt truncates inputs at 72 bytes, so plain bcrypt cannot honour the
# 8..128 character password policy.  bcrypt_sha256 pre-hashes the password and
# keeps the stored bcrypt format; plain bcrypt stays for existing hashes.
password_context = CryptContext(
    schemes=["bcrypt_sha256", "bcrypt"],
    deprecated=["bcrypt"],
)
