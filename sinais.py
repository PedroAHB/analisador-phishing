"""Sinais de phishing e veredito."""


def mesmo_dominio(a: str, b: str) -> bool:
    """Diz se os domínios são iguais ou se um é subdomínio do outro."""
    a, b = a.lower(), b.lower()
    if not a or not b:
        return False
    return a == b or a.endswith("." + b) or b.endswith("." + a)
