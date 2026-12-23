"""Lê um e-mail suspeito (.eml) e monta um relatório, sem abrir links nem anexos."""

import email
import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from html.parser import HTMLParser
from urllib.parse import urlsplit

METODOS = ("spf", "dkim", "dmarc")
CABECALHOS_DE_EMAIL = ("From", "Received", "Subject", "Date", "Message-ID")
TAGS_INVISIVEIS = {"script", "style", "title"}
TAGS_DE_BLOCO = {"p", "div", "br", "tr", "li", "table", "h1", "h2", "h3", "h4", "h5", "h6"}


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


def _dominio(url: str) -> str:
    try:
        # o navegador trata a barra invertida como barra comum
        return (urlsplit(url.replace("\\", "/")).hostname or "").rstrip(".")
    except ValueError:
        return ""


class _LeitorHTML(HTMLParser):
    """Separa o texto visível e os links de um corpo em HTML."""

    def __init__(self):
        super().__init__()
        self.trechos: list[str] = []
        self.links: list[tuple[str, str]] = []  # (texto, destino)
        self._destino: str | None = None
        self._texto_do_link: list[str] = []
        self._invisivel = ""

    def handle_starttag(self, tag, attrs):
        atributos = dict(attrs)
        if tag in TAGS_INVISIVEIS:
            self._invisivel = tag
        elif tag in TAGS_DE_BLOCO:
            self.trechos.append("\n")
        elif tag == "a":
            self._fechar_link()
            self._destino = atributos.get("href")
        elif tag == "form":
            self.links.append(("(formulário)", atributos.get("action") or ""))

    def handle_endtag(self, tag):
        if tag == self._invisivel:
            self._invisivel = ""
        elif tag in TAGS_DE_BLOCO:
            self.trechos.append("\n")
        elif tag == "a":
            self._fechar_link()

    def handle_data(self, data):
        if self._invisivel:
            return
        self.trechos.append(re.sub(r"\s+", " ", data))
        self._texto_do_link.append(data)

    def close(self):
        super().close()
        self._fechar_link()

    def _fechar_link(self):
        if self._destino is not None:
            self.links.append((" ".join("".join(self._texto_do_link).split()), self._destino))
        self._destino = None
        self._texto_do_link = []


def _partes(mensagem):
    """Percorre as partes do e-mail sem entrar em outro e-mail anexado."""
    if mensagem.get_content_maintype() == "message" or not mensagem.is_multipart():
        yield mensagem
    else:
        for parte in mensagem.get_payload():
            yield from _partes(parte)


def _decodificar(parte) -> str:
    conteudo = parte.get_payload(decode=True) or b""
    try:
        return conteudo.decode(parte.get_content_charset() or "utf-8", "replace")
    except (LookupError, ValueError):  # codificação inexistente ou inválida
        return conteudo.decode("utf-8", "replace")


def _ler_corpo(mensagem) -> tuple[str, list[Link], list[Anexo], list[str]]:
    """Devolve texto, links, anexos e avisos."""
    simples, em_html, achados, anexos, avisos = [], [], [], [], []
    for parte in _partes(mensagem):
        tipo = parte.get_content_type()
        nome = parte.get_filename() or ""
        if tipo == "message/rfc822":
            # sem hash: o Python remonta a mensagem e o resultado não bateria com o original
            anexos.append(Anexo(nome, tipo))
            avisos.append("Há um e-mail anexado, que não foi analisado")
        elif nome or parte.get_content_disposition() == "attachment" or tipo not in ("text/plain", "text/html"):
            conteudo = parte.get_payload(decode=True) or b""
            anexos.append(Anexo(nome, tipo, len(conteudo), hashlib.sha256(conteudo).hexdigest()))
        elif tipo == "text/html":
            leitor = _LeitorHTML()
            leitor.feed(_decodificar(parte))
            leitor.close()
            em_html.append("".join(leitor.trechos))
            achados += leitor.links
        else:
            simples.append(_decodificar(parte))

    texto_simples, texto_html = (_arrumar_linhas("\n".join(textos)) for textos in (simples, em_html))
    if texto_simples and texto_html:
        avisos.append("Há também uma versão em texto simples")
    destinos = {destino for _, destino in achados}
    for url in re.findall(r"https?://[^\s<>\"']+", texto_simples, re.IGNORECASE):
        url = url.rstrip(".,;:!?)]}")
        if url not in destinos:
            achados.append((url, url))

    links = []
    for texto, destino in dict.fromkeys(achados):
        url = re.sub(r"[\t\r\n]", "", destino).strip()  # o navegador também ignora
        if url and not re.match(r"#|(mailto|tel|cid):", url, re.IGNORECASE):
            links.append(Link(texto, url, _dominio(url)))
    return texto_html or texto_simples, links, anexos, avisos


def _arrumar_linhas(texto: str) -> str:
    linhas = (" ".join(linha.split()) for linha in texto.splitlines())
    return "\n".join(linha for linha in linhas if linha)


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
    texto, links, anexos, avisos_do_corpo = _ler_corpo(mensagem)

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
        texto=texto,
        links=links,
        anexos=anexos,
        avisos=avisos + avisos_do_corpo,
        sha256=hashlib.sha256(dados).hexdigest(),
    )
