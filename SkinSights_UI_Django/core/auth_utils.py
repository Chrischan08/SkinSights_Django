from django.contrib.auth.hashers import check_password as django_check_password, make_password

try:
    import bcrypt as _bcrypt
except ImportError:
    _bcrypt = None


def verify_user_password(raw_password: str, stored_hash: str) -> bool:
    if not raw_password or not stored_hash:
        return False

    if stored_hash.startswith(("$2y$", "$2a$", "$2b$")) and _bcrypt is not None:
        normalized_hash = stored_hash.replace("$2y$", "$2b$", 1).encode("utf-8")
        try:
            return _bcrypt.checkpw(raw_password.encode("utf-8"), normalized_hash)
        except ValueError:
            return False

    return django_check_password(raw_password, stored_hash)


def hash_user_password(raw_password: str) -> str:
    return make_password(raw_password)