import yaml


def read_config(path):
    with open("config/defaults.yaml", encoding="utf-8") as fh:
        defaults = yaml.safe_load(fh)
    return defaults
