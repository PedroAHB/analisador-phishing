"""Lê um e-mail suspeito (.eml) e monta um relatório, sem abrir links nem anexos."""

import email
import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from email import policy
from html.parser import HTMLParser
from urllib.parse import urlsplit

Achados = list[tuple[str, str]]  # (nome do sinal, motivo)

METODOS = ("spf", "dkim", "dmarc")
CABECALHOS_DE_EMAIL = ("From", "Received", "Subject", "Date", "Message-ID")
LIMITE_DO_TEXTO = 3000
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


def desarmar(texto: str) -> str:
    """Troca http por hxxp e . por [.] em links e endereços, para ninguém clicar sem querer."""

    def trocar(achado: re.Match) -> str:
        trecho = achado[0]
        if not re.search(r"://|@|www\.", trecho, re.IGNORECASE):
            return trecho
        trecho = re.sub("http", "hxxp", trecho, flags=re.IGNORECASE)
        return re.sub(r"\.(?=\w)", "[.]", trecho)

    return re.sub(r"\S+", trocar, texto)


def _marcar_invisiveis(texto: str) -> str:
    """Mostra o código de caracteres de controle, como os que invertem o texto."""
    return "".join(
        f"[U+{ord(letra):04X}]" if unicodedata.category(letra) in ("Cc", "Cf", "Cs") and letra != "\n" else letra
        for letra in texto
    )


def neutralizar(texto: str) -> str:
    """Põe o texto em uma linha de código do Markdown, onde nada é interpretado."""
    texto = _marcar_invisiveis(" ".join(texto.split())).replace("`", "'")
    return f"`{texto}`" if texto else "(vazio)"


def bloco(texto: str) -> str:
    """O mesmo que neutralizar, para textos de várias linhas."""
    return "```text\n" + _marcar_invisiveis(texto).replace("`", "'") + "\n```"


def gerar_relatorio(email: Email, veredito: str, fortes: Achados, fracos: Achados) -> str:
    """Monta o relatório. Tudo que vem do e-mail passa por neutralizar ou bloco."""

    def codigo(texto: str) -> str:
        return neutralizar(desarmar(texto))

    def lista(itens: list[str]) -> list[str]:
        return [f"- {item}" for item in itens] or ["Nenhum."]

    linhas = ["# Relatório de análise", "", f"**Veredito:** {veredito}", ""]
    sinais = [("Forte", *sinal) for sinal in fortes] + [("Fraco", *sinal) for sinal in fracos]
    linhas += [f"- **{peso}:** {nome}. {codigo(motivo)}" for peso, nome, motivo in sinais]
    linhas += [""] if sinais else []

    linhas += ["## Identificação", ""]
    linhas += [f"**Atenção:** {aviso}\n" for aviso in email.avisos]
    linhas += lista([
        f"Assunto: {codigo(email.assunto)}",
        f"Data: {codigo(email.data)}",
        f"Nome do remetente: {codigo(email.nome_remetente)}",
        f"From: {codigo(email.remetente)}",
        f"Reply-To: {codigo(', '.join(email.reply_to))}",
        f"Return-Path: {codigo(email.return_path)}",
        f"Para: {codigo(', '.join(email.destinatarios))}",
        f"Message-ID: {codigo(email.message_id)}",
        f"SHA-256 do arquivo: {codigo(email.sha256)}",
    ])

    linhas += ["", "## Autenticação", ""]
    if email.autenticacao_confiavel:
        linhas += lista([f"{metodo.upper()}: {codigo(email.autenticacao[metodo])}" for metodo in METODOS])
    else:
        linhas += ["Resultado **não confirmado**: nenhum cabeçalho veio do servidor confiável informado."]
    linhas += ["", "Cabeçalhos originais, do mais novo ao mais antigo:", ""]
    linhas += lista([codigo(valor) for valor in email.autenticacao_bruta])

    linhas += ["", "## Caminho", ""]
    linhas += ["Do mais novo ao mais antigo. Os mais antigos podem ter sido forjados.", ""]
    linhas += lista([codigo(valor) for valor in email.caminho])

    linhas += ["", "## Texto da mensagem", ""]
    invisiveis = sum(unicodedata.category(letra) == "Cf" for letra in email.texto)
    texto = "".join(letra for letra in email.texto if unicodedata.category(letra) != "Cf")
    if invisiveis:
        linhas += [f"O texto tinha {invisiveis} caracteres invisíveis, retirados aqui.", ""]
    if len(texto) > LIMITE_DO_TEXTO:
        texto = texto[:LIMITE_DO_TEXTO]
        linhas += ["Texto cortado em 3.000 caracteres.", ""]
    linhas += [bloco(desarmar(texto)) if texto else "Nenhum."]

    linhas += ["", "## Links", ""]
    linhas += lista([f"{codigo(link.texto)} → {codigo(link.url)}" for link in email.links])

    linhas += ["", "## Anexos", ""]
    linhas += lista([
        f"{codigo(anexo.nome)}, tipo {codigo(anexo.tipo)}, "
        + (f"{anexo.tamanho} bytes, SHA-256 {codigo(anexo.sha256)}" if anexo.sha256 else "hash não calculado")
        for anexo in email.anexos
    ])
    return "\n".join(linhas) + "\n"
