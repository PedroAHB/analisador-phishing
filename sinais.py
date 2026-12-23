"""Sinais de phishing e veredito.

Cada sinal recebe o e-mail já lido e devolve uma frase com o motivo, ou None se não disparar.
"""

import re
import unicodedata
from urllib.parse import unquote

PROVAVEL = "Provável phishing"
SUSPEITO = "Suspeito"
SEM_SINAIS = "Sem sinais encontrados"  # nunca "seguro": o golpe pode não ter disparado nenhum sinal

EXTENSOES_PERIGOSAS = (
    ".exe", ".scr", ".com", ".pif", ".msi", ".bat", ".cmd",  # programas
    ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".ps1",  # scripts
    ".lnk", ".url", ".iso", ".img", ".vhd", ".vhdx",  # atalhos e imagens de disco
    ".html", ".htm", ".xhtml", ".shtml", ".svg",  # páginas
    ".docm", ".dotm", ".xlsm", ".xlsb", ".pptm",  # Office com macro
)
EXTENSOES_DE_DOCUMENTO = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".png")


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


def sem_invisiveis(texto: str) -> str:
    """Tira caracteres que a vítima não vê, usados para esconder uma palavra do programa."""
    return "".join(letra for letra in texto if unicodedata.category(letra) != "Cf")


def dominios_no_texto(texto: str) -> list[str]:
    """Encontra domínios escritos no texto, inclusive o que vem depois do @."""
    texto = sem_invisiveis(texto)
    # o que vem antes do @, como joao.silva, não é domínio
    return re.findall(r"(?<![\w.+-])(?:[\w-]+\.)+[a-z]{2,}(?![\w@+-]|\.\w)", texto, re.IGNORECASE)


def dominio_mostrado(texto: str) -> str:
    """Devolve o domínio que a vítima lê no texto do link, ou vazio se não houver um."""
    palavras = sem_invisiveis(texto).lower().split()
    enderecos = [palavra for palavra in palavras if "://" in palavra or palavra.startswith("www.")]
    if not enderecos and len(palavras) == 1:
        palavra = palavras[0]
        # boleto.pdf tem forma de domínio, e e-mail no texto é comum em mensagens legítimas
        if "@" not in palavra and not palavra.endswith(EXTENSOES_DE_DOCUMENTO + (".zip", ".html", ".js")):
            enderecos = palavras
    if not enderecos:
        return ""
    sem_protocolo = re.sub(r"^.*?://", "", enderecos[0])
    dominios = dominios_no_texto(re.split(r"[/?#]", sem_protocolo)[0])
    return dominios[0].removeprefix("www.") if dominios else ""


def nome_da_empresa(dominio: str) -> str:
    """Devolve a parte do domínio que dá nome à empresa: mail.loja.com.br vira loja."""
    partes = dominio.lower().split(".")[:-1]  # tira o final: br, com, org
    if len(partes) > 1 and partes[-1] in ("com", "org", "net", "gov", "edu", "co"):  # .com.br, .co.uk
        partes.pop()
    return partes[-1] if partes else ""


def e_ip(dominio: str) -> bool:
    """Diz se o navegador trataria o domínio como um endereço IP."""
    if ":" in dominio:  # IPv6
        return True
    # nenhum domínio termina em número; 3221225985 e 0xc0000207 também são IPs
    ultima_parte = dominio.rpartition(".")[2]
    return re.fullmatch(r"\d+|0x[0-9a-f]*", ultima_parte) is not None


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


def sinal_nome_remetente(email) -> str | None:
    """Forte: o nome do remetente mostra um domínio que não é o dele."""
    dominio_real = dominio_do_endereco(email.remetente)
    for dominio in dominios_no_texto(email.nome_remetente):
        if dominios_diferentes(dominio, dominio_real):
            return f"Nome do remetente menciona o domínio {dominio}, mas o endereço real pertence a {dominio_real}"
    return None


def sinal_anexo_perigoso(email) -> str | None:
    """Forte: há um anexo que pode executar algo ou abrir uma página falsa."""
    for anexo in email.anexos:
        nome = anexo.nome.lower().rstrip(" .")  # o Windows ignora espaços e pontos no fim
        inicio = nome.rpartition(".")[0]  # boleto.pdf.exe vira boleto.pdf

        # 1. Extensão dupla: documento seguido de extensão perigosa
        if nome.endswith(EXTENSOES_PERIGOSAS) and inicio.endswith(EXTENSOES_DE_DOCUMENTO):
            return f"{anexo.nome} tem extensão dupla: parece um documento, mas não é"

        # 2. Extensão perigosa
        if nome.endswith(EXTENSOES_PERIGOSAS):
            return f"{anexo.nome} é de um tipo de arquivo perigoso"

        # 3. Anexo HTML
        if anexo.tipo == "text/html":
            return "Há uma página HTML anexada"

    return None


def sinal_link_suspeito(email) -> str | None:
    """Fraco: um link usa IP no lugar do domínio, ou letras que podem imitar outras."""
    for link in email.links:
        # 1. O domínio é um endereço IP
        if e_ip(link.dominio):
            return f"O link {link.url} usa um endereço IP no lugar do domínio"

        # 2. O domínio contém prefixo Punycode ou caracteres não ASCII
        if "xn--" in link.dominio or not link.dominio.isascii():
            return f"O domínio {link.dominio} usa letras que podem imitar outras"

    return None


def sinal_vitima_no_link(email) -> str | None:
    """Fraco: um link leva o endereço de quem recebeu o e-mail."""
    for link in email.links:
        url = unquote(link.url).lower()  # %40 vira @

        for destinatario in email.destinatarios:
            destinatario = destinatario.strip().lower()

            if destinatario and destinatario in url:
                return f"Um link para {link.dominio} contém o endereço do destinatário {destinatario}"

    return None


def sinal_empresa_da_vitima(email) -> str | None:
    """Fraco: o nome do remetente cita a empresa de quem recebeu, mas o e-mail vem de outro domínio."""
    dominio_real = dominio_do_endereco(email.remetente)
    # palavras inteiras, para "Empresarial" não ser confundido com "Empresa"
    palavras = re.findall(r"\w+", sem_invisiveis(email.nome_remetente).lower())

    for destinatario in email.destinatarios:
        dominio_da_vitima = dominio_do_endereco(destinatario)
        empresa = nome_da_empresa(dominio_da_vitima)

        if empresa in palavras and dominios_diferentes(dominio_da_vitima, dominio_real):
            return f"Nome do remetente cita {empresa}, a empresa do destinatário, mas o e-mail vem de {dominio_real}"

    return None


def sinal_link_disfarcado(email) -> str | None:
    """Forte: o texto do link mostra um domínio, mas o destino é outro."""
    for link in email.links:
        mostrado = dominio_mostrado(link.texto)
        destino = link.dominio.strip().lower()

        if dominios_diferentes(mostrado, destino):
            return (
                f"O link mostra o domínio {mostrado}, "
                f"mas leva para {destino}"
            )

    return None


SINAIS_FORTES = {
    "DMARC falhou": sinal_dmarc,
    "Link disfarçado": sinal_link_disfarcado,
    "Anexo perigoso": sinal_anexo_perigoso,
    "Nome de remetente enganoso": sinal_nome_remetente,
}
SINAIS_FRACOS = {
    "Reply-To em outro domínio": sinal_reply_to,
    "SPF ou DKIM falhou": sinal_spf_dkim,
    "Link suspeito": sinal_link_suspeito,
    "E-mail da vítima no link": sinal_vitima_no_link,
    "Nome da empresa da vítima": sinal_empresa_da_vitima,
}


def disparados(sinais: dict, email) -> list[tuple[str, str]]:
    """Testa cada sinal no e-mail e devolve (nome, motivo) dos que dispararam."""
    encontrados = []
    for nome, sinal in sinais.items():
        motivo = sinal(email)
        if motivo:
            encontrados.append((nome, motivo))
    return encontrados


def avaliar(email) -> tuple[str, list[tuple[str, str]], list[tuple[str, str]]]:
    """Devolve o veredito, os sinais fortes e os sinais fracos."""
    fortes = disparados(SINAIS_FORTES, email)
    fracos = disparados(SINAIS_FRACOS, email)

    if len(fortes) >= 2:
        veredito = PROVAVEL
    elif fortes or fracos:
        veredito = SUSPEITO
    else:
        veredito = SEM_SINAIS

    return veredito, fortes, fracos
