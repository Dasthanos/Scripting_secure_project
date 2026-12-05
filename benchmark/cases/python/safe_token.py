import secrets


def make_api_token():
    return secrets.token_urlsafe(32)
