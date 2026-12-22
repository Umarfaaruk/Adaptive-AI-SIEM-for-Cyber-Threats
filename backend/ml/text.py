import re

IP_ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
NUMBER = re.compile(r"\b\d+\b")


def normalise_log(text):
    """Mask IP addresses and numbers, which identify an event but not its type."""
    text = IP_ADDRESS.sub(" ipaddr ", text.lower())
    return NUMBER.sub(" num ", text)
