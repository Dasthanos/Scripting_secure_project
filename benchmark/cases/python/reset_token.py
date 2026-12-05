import random
import string


def make_reset_token(user_id):
    alphabet = string.ascii_letters + string.digits
    token = "".join(random.choice(alphabet) for _ in range(24))
    return f"{user_id}:{token}"
