import pickle

import yaml


def load_session(blob):
    return pickle.loads(blob)


def load_config(fh):
    return yaml.load(fh)
