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


def sinal_spf_dkim(email) -> str | None:
    """Fraco: SPF ou DKIM falhou, sem falha de DMARC, segundo o servidor confiável."""

    if not email.autenticacao_confiavel or email.autenticacao["dmarc"] == "fail":
        return None

    if email.autenticacao["spf"] in ("fail", "softfail"):
        return "SPF falhou: o domínio do Return-Path não autoriza o servidor que enviou"

    if email.autenticacao["dkim"] == "fail":
        return "DKIM falhou: a assinatura do e-mail não confere"

    return None


def sinal_dmarc(email) -> str | None:
    """Forte: o DMARC falhou, segundo o servidor confiável."""

    if not email.autenticacao_confiavel:
        return None

    if email.autenticacao["dmarc"] == "fail":
        return "DMARC falhou: a mensagem não passou na validação de autenticação e alinhamento do domínio."

    return None
