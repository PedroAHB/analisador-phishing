"""Sinais de phishing e veredito."""


def mesmo_dominio(a: str, b: str) -> bool:
    """Diz se os domínios são iguais ou se um é subdomínio do outro."""
    a, b = a.lower(), b.lower()
    if not a or not b:
        return False
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def sinal_reply_to(email) -> str | None:
    """Fraco: a resposta iria para um domínio diferente do domínio do remetente."""
    dominio_remetente = email.remetente.rpartition("@")[2].strip().lower()

    for endereco in email.reply_to:
        dominio_resposta = endereco.rpartition("@")[2].strip().lower()

        if dominio_remetente and dominio_resposta and not mesmo_dominio(dominio_remetente, dominio_resposta):
            return f"Remetente {email.remetente}, mas a resposta vai para {endereco}"

    return None
