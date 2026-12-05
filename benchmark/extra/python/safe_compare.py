import hmac
import secrets


def new_session_id():
    return secrets.token_hex(16)


def check_signature(expected, given):
    return hmac.compare_digest(expected, given)
