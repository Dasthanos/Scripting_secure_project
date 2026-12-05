import jwt


def current_user(auth_header):
    token = auth_header.split(" ", 1)[1]
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims["sub"]
