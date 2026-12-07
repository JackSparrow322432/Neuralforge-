import jwt
import requests


def fetch(url):
    return requests.get(url, verify=False, timeout=10)


def current_user(token):
    return jwt.decode(token, options={"verify_signature": False})
