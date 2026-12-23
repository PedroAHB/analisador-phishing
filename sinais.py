"""Sinais de phishing e veredito.

Cada sinal recebe o e-mail já lido e devolve uma frase com o motivo, ou None se não disparar.
"""


def dominio_do_endereco(endereco: str) -> str:
    """Devolve o que vem depois do @: ana@loja.example vira loja.example."""
    return endereco.rpartition("@")[2]


def mesmo_dominio(a: str, b: str) -> bool:
    """Diz se os domínios são iguais ou se um é subdomínio do outro."""
    a, b = a.lower(), b.lower()
    if not a or not b:
        return False
    # o ponto impede que falsaloja.com passe por subdomínio de loja.com
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def dominios_diferentes(a: str, b: str) -> bool:
    """Diz se os domínios são diferentes. Se faltar um deles, não afirma nada: devolve False."""
    if not a or not b:
        return False
    return not mesmo_dominio(a, b)


def sinal_reply_to(email) -> str | None:
    """Fraco: a resposta iria para um domínio diferente do domínio do remetente."""
    for endereco in email.reply_to:
        if dominios_diferentes(dominio_do_endereco(email.remetente), dominio_do_endereco(endereco)):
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
        return "DMARC falhou: a mensagem não passou na validação de autenticação e alinhamento do domínio"
    return None
