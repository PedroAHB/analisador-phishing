"""Lê um e-mail suspeito (.eml) e monta um relatório, sem abrir links nem anexos.

O arquivo segue a ordem do trabalho:
1. autenticação: SPF, DKIM e DMARC;
2. corpo: texto, links e anexos;
3. ler_email, que junta tudo em um objeto Email;
4. relatório, com o conteúdo do e-mail neutralizado;
5. analisar, que faz os passos acima com um arquivo;
6. main, que recebe o comando do terminal ou abre o menu.
"""

import argparse
import hashlib
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from email import message_from_bytes, policy
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import menu
from sinais import PROVAVEL, SEM_SINAIS, SUSPEITO, avaliar, sem_invisiveis

Achados = list[tuple[str, str]]  # (nome do sinal, motivo)

CABECALHOS_DE_EMAIL = ("From", "Received", "Subject", "Date", "Message-ID")
LIMITE_DO_TEXTO = 3000
TAGS_INVISIVEIS = {"script", "style", "title"}
TAGS_DE_BLOCO = {"p", "div", "br", "tr", "li", "table", "h1", "h2", "h3", "h4", "h5", "h6"}

# o que o analista deve fazer em cada veredito
ROTEIROS = {
    PROVAVEL: """\
1. Não clicar, não responder e guardar o arquivo `.eml` original.
2. Procurar quem mais recebeu, pelo remetente, assunto, link e hash do anexo.
3. Bloquear o remetente, o domínio e o link, e remover a mensagem das caixas de entrada.
4. Descobrir se alguém clicou, digitou a senha ou abriu o anexo.
5. Se alguém digitou a senha: trocar a senha, encerrar as sessões abertas e revisar o MFA.
6. Se alguém abriu o anexo: isolar a máquina e procurar no SIEM novos processos, PowerShell e persistência.
7. Registrar o caso e avisar os usuários.""",
    SUSPEITO: """\
1. Não clicar nem responder até concluir a análise.
2. Confirmar com o suposto remetente por outro canal, nunca respondendo ao e-mail.
3. Avaliar os sinais e o texto da mensagem.
4. Se for golpe, seguir o roteiro de "Provável phishing". Se não for, anotar o falso positivo e o motivo.""",
    SEM_SINAIS: """\
1. Lembrar que o e-mail ainda pode ser um golpe que o programa não reconhece.
2. Ler o texto: há pressa, ameaça ou pedido de senha, pagamento ou dado pessoal?
3. Na dúvida, tratar como "Suspeito".""",
}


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
    sha256: str = ""  # vazio em e-mail ou aviso de entrega anexado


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
    valor = re.sub(r'"[^";]*"', "", valor)  # aspas que abrem e fecham no mesmo resultado
    ultima_aspa = valor.rfind('"')
    fora = []
    abertos = 0  # quantos parênteses estão abertos: comentários podem estar um dentro do outro
    entre_aspas = False
    for posicao, letra in enumerate(valor):
        # dentro de um comentário, a aspa é uma letra comum; sem outra depois, ela não abre nada
        if letra == '"' and not abertos and (entre_aspas or posicao < ultima_aspa):
            entre_aspas = not entre_aspas
        elif entre_aspas:
            continue
        elif letra == "(":
            abertos += 1
            fora.append(" ")
        elif letra == ")" and abertos:
            abertos -= 1
        elif not abertos:
            fora.append(letra)
    return "".join(fora)


def ler_autenticacao(valores: list[str], servidor: str | None) -> dict[str, str] | None:
    """Lê SPF, DKIM e DMARC do cabeçalho mais ao topo escrito pelo servidor confiável.

    Cada servidor escreve acima do que já existia, então o que está abaixo pode ter
    vindo do atacante. Devolve None se nenhum cabeçalho for do servidor confiável.
    """
    if not servidor:
        return None
    for valor in valores:
        partes = _sem_aspas_nem_comentarios(valor).lower().split(";")
        nome = partes[0].split()  # pode vir com um número de versão: "mx.exemplo.com 1"
        if nome and nome[0] == servidor.lower():
            return _ler_resultados(partes[1:])
    return None


def _ler_resultados(partes: list[str]) -> dict[str, str]:
    """Transforma ["spf=pass ...", "dmarc=fail ..."] em {"spf": "pass", ...}."""
    resultados = {"spf": "ausente", "dkim": "ausente", "dmarc": "ausente"}
    for parte in partes:
        achado = re.match(r"\s*(spf|dkim|dmarc)\s*=\s*(\w+)", parte)
        if achado:
            metodo, resultado = achado.groups()
            # um e-mail pode ter várias assinaturas DKIM, e uma válida basta
            if resultados[metodo] == "ausente" or (metodo == "dkim" and resultado == "pass"):
                resultados[metodo] = resultado
    return resultados


def _textos(mensagem, nome: str) -> list[str]:
    """Devolve todos os cabeçalhos com esse nome, na ordem do arquivo."""
    return [str(valor).strip() for valor in mensagem.get_all(nome, [])]


def _primeiro_texto(mensagem, nome: str) -> str:
    textos = _textos(mensagem, nome)
    return textos[0] if textos else ""


def _enderecos(mensagem, nome: str) -> list[tuple[str, str]]:
    """Devolve (nome mostrado, endereço em minúsculas), só com endereços válidos."""
    enderecos = []
    for cabecalho in mensagem.get_all(nome, []):
        for item in cabecalho.addresses:
            if re.fullmatch(r"[^@\s<>]+@[^@\s<>]+", item.addr_spec):
                enderecos.append((item.display_name, item.addr_spec.lower()))
    return enderecos


def _dominio(url: str) -> str:
    """Devolve o domínio que o navegador abriria, ou vazio se a URL for inválida."""
    # o navegador aceita barra invertida e qualquer número de barras depois de https:
    url = re.sub(r"^(https?):/*", r"\1://", url.replace("\\", "/"), flags=re.IGNORECASE)
    try:
        return (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return ""


class _LeitorHTML(HTMLParser):
    """Separa o texto visível e os links de um corpo em HTML.

    O HTMLParser chama handle_starttag em cada <tag>, handle_endtag em cada </tag>
    e handle_data em cada texto entre elas.
    """

    def __init__(self):
        super().__init__()
        self.trechos: list[str] = []
        self.links: list[tuple[str, str]] = []  # (texto, destino)
        self._destino: str | None = None  # do link que está aberto
        self._trecho: list[str] = []  # texto do link aberto ou, fora de um link, desde o último
        self._invisivel = ""  # tag aberta cujo texto a vítima não vê

    def handle_starttag(self, tag, attrs):
        atributos = dict(attrs)
        if tag in TAGS_INVISIVEIS:
            self._invisivel = tag
        elif tag in TAGS_DE_BLOCO:
            self._quebrar_linha()
        elif tag == "a":
            self._fechar_trecho()
            self._destino = atributos.get("href")
        elif tag == "form":
            self.links.append(("(formulário)", atributos.get("action") or ""))

    def handle_endtag(self, tag):
        if tag == self._invisivel:
            self._invisivel = ""
        elif tag in TAGS_DE_BLOCO:
            self._quebrar_linha()
        elif tag == "a":
            self._fechar_trecho()

    def handle_data(self, data):
        if self._invisivel:
            return
        self.trechos.append(re.sub(r"\s+", " ", data))
        self._trecho.append(data)

    def close(self):
        super().close()
        self._fechar_trecho()

    def _quebrar_linha(self):
        self.trechos.append("\n")
        self._trecho.append("\n")

    def _fechar_trecho(self):
        texto = "".join(self._trecho)
        if self._destino is not None:
            self.links.append((" ".join(texto.split()), self._destino))
        else:
            # muitos programas de e-mail deixam clicável uma URL escrita fora de um link
            self.links += _links_do_texto(texto)
        self._destino = None
        self._trecho = []


def _partes(mensagem):
    """Percorre as partes do e-mail sem entrar em outro e-mail anexado."""
    if mensagem.get_content_maintype() == "message" or not mensagem.is_multipart():
        yield mensagem
    else:
        for parte in mensagem.get_payload():
            yield from _partes(parte)


def _decodificar(parte) -> str:
    """Transforma os bytes de uma parte em texto, mesmo com codificação errada."""
    conteudo = parte.get_payload(decode=True) or b""
    try:
        return conteudo.decode(parte.get_content_charset() or "utf-8", "replace")
    except (LookupError, ValueError):  # codificação inexistente ou inválida
        return conteudo.decode("utf-8", "replace")


def _arrumar_linhas(texto: str) -> str:
    """Tira espaços repetidos e linhas vazias."""
    linhas = [" ".join(linha.split()) for linha in texto.splitlines()]
    return "\n".join(linha for linha in linhas if linha)


def _links_do_texto(texto: str) -> list[tuple[str, str]]:
    """Acha as URLs escritas em texto simples, onde o texto mostrado é a própria URL."""
    urls = re.findall(r"https?://[^\s<>\"']+", texto, re.IGNORECASE)
    urls = [url.rstrip(".,;:!?)]}") for url in urls]
    return [(url, url) for url in urls]


def _montar_links(achados: list[tuple[str, str]]) -> list[Link]:
    """Tira os repetidos e o que não abre página, e descobre o domínio de cada link."""
    links = []
    for texto, destino in dict.fromkeys(achados):  # tira repetidos e mantém a ordem
        url = re.sub(r"[\t\r\n]", "", destino).strip()  # o navegador também ignora
        if url and not re.match(r"#|(mailto|tel|cid):", url, re.IGNORECASE):
            links.append(Link(texto, url, _dominio(url)))
    return links


def _ler_corpo(mensagem) -> tuple[str, list[Link], list[Anexo], list[str]]:
    """Devolve texto, links, anexos e avisos."""
    textos_simples = []
    textos_html = []
    links_html = []
    anexos = []
    avisos = []
    for parte in _partes(mensagem):
        tipo = parte.get_content_type()
        nome = parte.get_filename() or ""
        e_texto = tipo in ("text/plain", "text/html")
        if tipo == "message/rfc822":
            # sem hash: o Python remonta a mensagem e o resultado não bateria com o original
            anexos.append(Anexo(nome, tipo))
            avisos.append("Há um e-mail anexado, que não foi analisado")
        elif parte.is_multipart():  # aviso de entrega: o Python também remonta
            anexos.append(Anexo(nome, tipo))
        elif nome or not e_texto or parte.get_content_disposition() == "attachment":
            conteudo = parte.get_payload(decode=True) or b""
            anexos.append(Anexo(nome, tipo, len(conteudo), hashlib.sha256(conteudo).hexdigest()))
        elif tipo == "text/html":
            leitor = _LeitorHTML()
            leitor.feed(_decodificar(parte))
            leitor.close()
            textos_html.append("".join(leitor.trechos))
            links_html += leitor.links
        else:
            textos_simples.append(_decodificar(parte))

    texto_simples = _arrumar_linhas("\n".join(textos_simples))
    texto_html = _arrumar_linhas("\n".join(textos_html))
    if texto_simples and texto_html:
        avisos.append("Há também uma versão em texto simples, que não aparece neste relatório e pode ser diferente")

    # a versão simples costuma repetir os links da HTML, então só entram os novos
    destinos_html = {destino for _, destino in links_html}
    links_novos = [link for link in _links_do_texto(texto_simples) if link[1] not in destinos_html]
    return texto_html or texto_simples, _montar_links(links_html + links_novos), anexos, avisos


def ler_email(dados: bytes, servidor_confiavel: str | None = None) -> Email:
    """Lê os bytes de um .eml. Gera ValueError se não parecer um e-mail."""
    mensagem = message_from_bytes(dados, policy=policy.default)
    if not any(nome in mensagem for nome in CABECALHOS_DE_EMAIL):
        raise ValueError("o arquivo não parece ser um e-mail")

    texto, links, anexos, avisos = _ler_corpo(mensagem)

    remetentes = _enderecos(mensagem, "From")
    if remetentes:
        nome_remetente, remetente = remetentes[0]
    else:
        nome_remetente, remetente = _primeiro_texto(mensagem, "From"), ""
        avisos.insert(0, "Remetente não identificado")
    if len(remetentes) > 1:
        avisos.insert(0, "Mais de um remetente")

    destinatarios = [endereco for _, endereco in _enderecos(mensagem, "To")]
    destinatarios += [valor.strip("<>").lower() for valor in _textos(mensagem, "Delivered-To") if "@" in valor]

    autenticacao_bruta = _textos(mensagem, "Authentication-Results")
    autenticacao = ler_autenticacao(autenticacao_bruta, servidor_confiavel)

    return Email(
        assunto=_primeiro_texto(mensagem, "Subject"),
        data=_primeiro_texto(mensagem, "Date"),
        message_id=_primeiro_texto(mensagem, "Message-ID"),
        return_path=_primeiro_texto(mensagem, "Return-Path").strip("<>"),
        nome_remetente=nome_remetente,
        remetente=remetente,
        reply_to=[endereco for _, endereco in _enderecos(mensagem, "Reply-To")],
        destinatarios=destinatarios,
        autenticacao=autenticacao or {},
        autenticacao_confiavel=autenticacao is not None,
        autenticacao_bruta=autenticacao_bruta,
        caminho=_textos(mensagem, "Received"),
        texto=texto,
        links=links,
        anexos=anexos,
        avisos=avisos,
        sha256=hashlib.sha256(dados).hexdigest(),
    )


def _desarmar_palavra(palavra: str) -> str:
    if not re.search(r"https?:|://|@|www\.", palavra, re.IGNORECASE):
        return palavra
    palavra = re.sub("http", "hxxp", palavra, flags=re.IGNORECASE)
    return re.sub(r"\.(?=\w)", "[.]", palavra)


def desarmar(texto: str) -> str:
    """Troca http por hxxp e . por [.] em links e endereços, para ninguém clicar sem querer."""
    return re.sub(r"\S+", lambda achado: _desarmar_palavra(achado[0]), texto)


def _marcar_invisiveis(texto: str) -> str:
    """Mostra o código de caracteres de controle, como os que invertem o texto."""
    letras = []
    for letra in texto:
        if letra != "\n" and unicodedata.category(letra) in ("Cc", "Cf", "Cs"):
            letra = f"[U+{ord(letra):04X}]"
        letras.append(letra)
    return "".join(letras)


def neutralizar(texto: str) -> str:
    """Põe o texto em uma linha de código do Markdown, onde nada é interpretado."""
    texto = _marcar_invisiveis(" ".join(texto.split())).replace("`", "'")
    return f"`{texto}`" if texto else "(vazio)"


def bloco(texto: str) -> str:
    """O mesmo que neutralizar, para textos de várias linhas."""
    return "```text\n" + _marcar_invisiveis(texto).replace("`", "'") + "\n```"


def _codigo(texto: str) -> str:
    return neutralizar(desarmar(texto))


def _lista(itens: list[str]) -> str:
    return "\n".join(f"- {item}" for item in itens) or "Nenhum."


def _secao_sinais(fortes: Achados, fracos: Achados) -> str:
    itens = [f"**Forte:** {nome}. {_codigo(motivo)}" for nome, motivo in fortes]
    itens += [f"**Fraco:** {nome}. {_codigo(motivo)}" for nome, motivo in fracos]
    return _lista(itens) if itens else ""


def _secao_identificacao(email: Email) -> str:
    avisos = "".join(f"**Atenção:** {aviso}\n\n" for aviso in email.avisos)
    return avisos + _lista([
        f"Assunto: {_codigo(email.assunto)}",
        f"Data: {_codigo(email.data)}",
        f"Nome do remetente: {_codigo(email.nome_remetente)}",
        f"From: {_codigo(email.remetente)}",
        f"Reply-To: {_codigo(', '.join(email.reply_to))}",
        f"Return-Path: {_codigo(email.return_path)}",
        f"Para: {_codigo(', '.join(email.destinatarios))}",
        f"Message-ID: {_codigo(email.message_id)}",
        f"SHA-256 do arquivo: {_codigo(email.sha256)}",
    ])


def _secao_autenticacao(email: Email) -> str:
    if email.autenticacao_confiavel:
        resultado = _lista([f"{metodo.upper()}: {_codigo(valor)}" for metodo, valor in email.autenticacao.items()])
    else:
        resultado = "Resultado **não confirmado**: nenhum cabeçalho veio de um servidor confiável."
    originais = _lista([_codigo(valor) for valor in email.autenticacao_bruta])
    return f"{resultado}\n\nCabeçalhos originais, do mais novo ao mais antigo:\n\n{originais}"


def _secao_caminho(email: Email) -> str:
    aviso = "Do mais novo ao mais antigo. Os mais antigos podem ter sido forjados."
    return f"{aviso}\n\n{_lista([_codigo(valor) for valor in email.caminho])}"


def _secao_texto(email: Email) -> str:
    if not email.texto:
        return "Nenhum."
    texto = sem_invisiveis(email.texto)
    invisiveis = len(email.texto) - len(texto)
    notas = ""
    if invisiveis:
        notas += f"O texto tinha {invisiveis} caracteres invisíveis, retirados aqui.\n\n"
    if len(texto) > LIMITE_DO_TEXTO:
        texto = texto[:LIMITE_DO_TEXTO]
        notas += "Texto cortado em 3.000 caracteres.\n\n"
    return notas + bloco(desarmar(texto))


def _secao_anexos(email: Email) -> str:
    itens = []
    for anexo in email.anexos:
        detalhes = "hash não calculado"
        if anexo.sha256:
            detalhes = f"{anexo.tamanho} bytes, SHA-256 {_codigo(anexo.sha256)}"
        itens.append(f"{_codigo(anexo.nome)}, tipo {_codigo(anexo.tipo)}, {detalhes}")
    return _lista(itens)


def gerar_relatorio(email: Email, veredito: str, fortes: Achados, fracos: Achados) -> str:
    """Monta o relatório. Tudo que vem do e-mail passa por neutralizar ou bloco."""
    links = [f"{_codigo(link.texto)} → {_codigo(link.url)}" for link in email.links]
    ressalva = "Isso não quer dizer que o e-mail é seguro." if veredito == SEM_SINAIS else ""
    secoes = [
        "# Relatório de análise",
        f"**Veredito:** {veredito}",
        ressalva,
        _secao_sinais(fortes, fracos),
        "## Identificação",
        _secao_identificacao(email),
        "## Autenticação",
        _secao_autenticacao(email),
        "## Caminho",
        _secao_caminho(email),
        "## Texto da mensagem",
        _secao_texto(email),
        "## Links",
        _lista(links),
        "## Anexos",
        _secao_anexos(email),
        "## O que fazer",
        ROTEIROS[veredito],
    ]
    return "\n\n".join(secao for secao in secoes if secao) + "\n"


def analisar(arquivo: Path, servidor_confiavel: str | None = None) -> tuple[str, Achados, Achados, str]:
    """Devolve o veredito, os sinais fortes, os fracos e o relatório. Se não der, ValueError diz o motivo."""
    try:
        dados = arquivo.read_bytes()
    except OSError:
        raise ValueError(f"não foi possível ler {arquivo}. Confira o caminho e a permissão") from None

    try:
        email = ler_email(dados, servidor_confiavel)
    except (IndexError, RecursionError):  # a biblioteca do Python falha com alguns e-mails malformados
        raise ValueError(f"{arquivo} tem partes ou cabeçalhos malformados e não pode ser analisado") from None

    veredito, fortes, fracos = avaliar(email)
    return veredito, fortes, fracos, gerar_relatorio(email, veredito, fortes, fracos)


def _erro(mensagem: str) -> int:
    print(f"Erro: {mensagem}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    """Analisa o arquivo pedido, ou abre o menu se não houver um. Devolve 0 se deu certo e 1 se houve erro."""
    comando = argparse.ArgumentParser(description="Analisa um e-mail suspeito, sem abrir links nem anexos.")
    comando.add_argument("arquivo", type=Path, nargs="?", help="e-mail original, em .eml; sem ele, abre o menu")
    comando.add_argument("--servidor-confiavel", help="servidor que recebeu o e-mail, como mx.google.com")
    comando.add_argument("--saida", type=Path, help="arquivo para gravar o relatório; sem ele, aparece na tela")
    opcoes = comando.parse_args(argv)

    if not opcoes.arquivo:
        if opcoes.servidor_confiavel or opcoes.saida or not menu.disponivel():
            comando.error("informe o arquivo .eml. O menu abre sem nenhuma opção, no terminal do Windows")
        try:
            return menu.abrir(analisar)
        except KeyboardInterrupt:  # Ctrl+C é só outro jeito de sair
            return 0

    try:
        veredito, _, _, relatorio = analisar(opcoes.arquivo, opcoes.servidor_confiavel)
    except ValueError as erro:
        return _erro(str(erro))

    if not opcoes.saida:
        print(relatorio, end="")
        return 0

    try:
        if opcoes.saida.exists() and opcoes.saida.samefile(opcoes.arquivo):
            return _erro("o relatório seria gravado por cima do e-mail; escolha outro nome")
        opcoes.saida.write_text(relatorio, encoding="utf-8")
    except OSError:
        return _erro(f"não foi possível gravar {opcoes.saida}. Confira o caminho e a permissão")
    print(f"{veredito}. Relatório gravado em {opcoes.saida}")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")  # o padrão do Windows pode não ter emoji
    sys.exit(main())
