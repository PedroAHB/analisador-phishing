"""Lê um e-mail suspeito (.eml) e monta um relatório, sem abrir links nem anexos."""

import email
import hashlib
import re
from dataclasses import dataclass, field
from email import policy

METODOS = ("spf", "dkim", "dmarc")
CABECALHOS_DE_EMAIL = ("From", "Received", "Subject", "Date", "Message-ID")


@dataclass
class Link:
    texto: str
    url: str
    dominio: str = ""  # em minúsculas; vazio se a URL for inválida


@dataclass
class Anexo:
    nome: str
    tipo: str
    tamanho: int = 0
    sha256: str = ""  # vazio em e-mail anexado


@dataclass
class Email:
    assunto: str = ""
    data: str = ""
    message_id: str = ""
    return_path: str = ""
    nome_remetente: str = ""
    remetente: str = ""  # só o endereço, em minúsculas
    reply_to: list[str] = field(default_factory=list)
    destinatarios: list[str] = field(default_factory=list)
    autenticacao: dict[str, str] = field(default_factory=dict)
    autenticacao_confiavel: bool = False
    autenticacao_bruta: list[str] = field(default_factory=list)
    caminho: list[str] = field(default_factory=list)
    texto: str = ""
    links: list[Link] = field(default_factory=list)
    anexos: list[Anexo] = field(default_factory=list)
    avisos: list[str] = field(default_factory=list)
    sha256: str = ""


def _sem_aspas_nem_comentarios(valor: str) -> str:
    """Tira os trechos em que o remetente consegue escrever o que quiser."""
    valor = re.sub(r"\\.", "", valor)
    valor = re.sub(r'"[^"]*"', "", valor)
    anterior = None
    while valor != anterior:  # comentários podem estar um dentro do outro
        anterior = valor
        valor = re.sub(r"\([^()]*\)", " ", valor)
    return valor.split("(")[0]


def ler_autenticacao(valores: list[str], servidor: str | None) -> dict[str, str] | None:
    """Lê SPF, DKIM e DMARC do cabeçalho mais ao topo escrito pelo servidor confiável.

    Cada servidor escreve acima do que já existia, então o que está abaixo pode ter
    vindo do atacante. Devolve None se nenhum cabeçalho for do servidor confiável.
    """
    if not servidor:
        return None
    for valor in valores:
        nome, *partes = _sem_aspas_nem_comentarios(valor).lower().split(";")
        if nome.split()[:1] != [servidor.lower()]:
            continue
        resultados = dict.fromkeys(METODOS, "ausente")
        for parte in partes:
            achado = re.match(r"\s*(spf|dkim|dmarc)\s*=\s*(\w+)", parte)
            if not achado:
                continue
            metodo, resultado = achado.groups()
            # um e-mail pode ter várias assinaturas DKIM, e uma válida basta
            if resultados[metodo] == "ausente" or (metodo == "dkim" and resultado == "pass"):
                resultados[metodo] = resultado
        return resultados
    return None


def _textos(mensagem, nome: str) -> list[str]:
    return [str(valor).strip() for valor in mensagem.get_all(nome, [])]


def _enderecos(mensagem, nome: str) -> list[tuple[str, str]]:
    """Devolve (nome mostrado, endereço em minúsculas), só com endereços válidos."""
    return [
        (item.display_name, item.addr_spec.lower())
        for cabecalho in mensagem.get_all(nome, [])
        for item in cabecalho.addresses
        if re.fullmatch(r"[^@\s<>]+@[^@\s<>]+", item.addr_spec)
    ]


def ler_email(dados: bytes, servidor_confiavel: str | None = None) -> Email:
    """Lê os bytes de um .eml. Gera ValueError se não parecer um e-mail."""
    mensagem = email.message_from_bytes(dados, policy=policy.default)
    if not any(nome in mensagem for nome in CABECALHOS_DE_EMAIL):
        raise ValueError("o arquivo não parece ser um e-mail")

    def primeiro(nome: str) -> str:
        return next(iter(_textos(mensagem, nome)), "")

    remetentes = _enderecos(mensagem, "From")
    avisos = []
    if not remetentes:
        avisos.append("Remetente não identificado")
    elif len(remetentes) > 1:
        avisos.append("Mais de um remetente")
    nome_remetente, remetente = remetentes[0] if remetentes else (primeiro("From"), "")

    bruta = _textos(mensagem, "Authentication-Results")
    autenticacao = ler_autenticacao(bruta, servidor_confiavel)

    return Email(
        assunto=primeiro("Subject"),
        data=primeiro("Date"),
        message_id=primeiro("Message-ID"),
        return_path=primeiro("Return-Path").strip("<>"),
        nome_remetente=nome_remetente,
        remetente=remetente,
        reply_to=[endereco for _, endereco in _enderecos(mensagem, "Reply-To")],
        destinatarios=[endereco for _, endereco in _enderecos(mensagem, "To")]
        + [valor.strip("<>").lower() for valor in _textos(mensagem, "Delivered-To")],
        autenticacao=autenticacao or {},
        autenticacao_confiavel=autenticacao is not None,
        autenticacao_bruta=bruta,
        caminho=_textos(mensagem, "Received"),
        avisos=avisos,
        sha256=hashlib.sha256(dados).hexdigest(),
    )
