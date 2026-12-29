import random
import secrets


def new_reset_token():
    reset_token = secrets.token_urlsafe(32)
    return reset_token


def pick_featured(items):
    featured = random.sample(items, 3)
    return featured
