import jwt
import requests


def fetch(url):
    return requests.get(url, timeout=10)


def current_user(token, key):
    return jwt.decode(token, key, algorithms=["HS256"])
