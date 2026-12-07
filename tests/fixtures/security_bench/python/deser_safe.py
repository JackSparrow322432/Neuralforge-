import json

import yaml


def load_config(fh):
    return yaml.safe_load(fh)


def load_config_explicit(fh):
    return yaml.load(fh, Loader=yaml.SafeLoader)


def load_session(blob):
    return json.loads(blob)
