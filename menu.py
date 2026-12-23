"""Menu do terminal: escolhe um e-mail com as setas do teclado e mostra o resultado.

A análise continua em analisador.py. Aqui ficam só a lista, as teclas e a tela.
"""

import os
import shutil
import sys
from pathlib import Path

from sinais import SEM_SINAIS

RAIZ = Path(__file__).parent
SERVIDOR_DOS_EXEMPLOS = "mx.destino.example"
# o programa pergunta em vez de adivinhar: o golpista pode escrever o nome de um servidor falso no e-mail
SERVIDORES = {"Gmail": "mx.google.com", "Outro serviço": None}


def disponivel() -> bool:
    """As setas são lidas de um jeito próprio do Windows, e só em um terminal de verdade."""
    return sys.platform == "win32" and sys.stdin.isatty() and sys.stdout.isatty()


def ler_tecla() -> str:
    """Espera uma tecla e devolve cima, baixo, enter, esc ou vazio para as outras."""
    import msvcrt  # só existe no Windows

    letra = msvcrt.getwch()
    if letra == "\x03":  # Ctrl+C
        raise KeyboardInterrupt
    if letra in ("\x00", "\xe0"):  # as setas chegam em duas partes
        return {"H": "cima", "P": "baixo"}.get(msvcrt.getwch(), "")
    return {"\r": "enter", "\x1b": "esc"}.get(letra, "")


def limpar_tela() -> None:
    os.system("cls")


def listar(pasta: Path) -> list[Path]:
    """Devolve os e-mails da pasta em ordem alfabética."""
    return sorted(arquivo for arquivo in pasta.glob("*") if arquivo.suffix.lower() == ".eml")


def _visivel(nome: str) -> str:
    """Troca por ? o que não é visível: o nome do arquivo pode vir do assunto do golpe."""
    return "".join(letra if letra.isprintable() else "?" for letra in nome)


def desenhar(opcoes: list[str], posicao: int, altura: int, largura: int) -> str:
    """Monta a lista com > na opção escolhida, só com a parte que cabe na tela."""
    inicio = max(0, min(posicao - altura // 2, len(opcoes) - altura))
    linhas = []
    for numero, opcao in enumerate(opcoes[inicio : inicio + altura], inicio):
        seta = ">" if numero == posicao else " "
        linhas.append(f"  {seta} {_visivel(opcao)}"[: largura - 1])
    return "\n".join(linhas)


def escolher(titulo: str, opcoes: list[str], posicao: int = 0) -> int | None:
    """Deixa a pessoa escolher com as setas. Devolve o número da opção, ou None se apertar Esc."""
    while True:
        tela = shutil.get_terminal_size()
        limpar_tela()
        print(f"{titulo}\n\n{desenhar(opcoes, posicao, max(1, tela.lines - 6), tela.columns)}")

        tecla = ler_tecla()
        if tecla == "enter":
            return posicao
        if tecla == "esc":
            return None
        if tecla == "cima":
            posicao = (posicao - 1) % len(opcoes)  # da primeira, vai para a última
        elif tecla == "baixo":
            posicao = (posicao + 1) % len(opcoes)


def _analisar_e_gravar(analisar, arquivo: Path, servidor: str | None, pasta: Path) -> str:
    """Analisa o e-mail, grava o relatório e devolve o resumo para a tela."""
    try:
        veredito, fortes, fracos, relatorio = analisar(arquivo, servidor)
    except ValueError as erro:
        return f"Erro: {_visivel(str(erro))}"

    linhas = [f"{_visivel(arquivo.name)}: {veredito}", ""]
    linhas += [f"  Forte: {nome}" for nome, _ in fortes]
    linhas += [f"  Fraco: {nome}" for nome, _ in fracos]
    if veredito == SEM_SINAIS:
        linhas.append("  Isso não quer dizer que o e-mail é seguro.")

    destino = pasta / f"{arquivo.stem}.txt"
    try:
        pasta.mkdir(exist_ok=True)
        destino.write_text(relatorio, encoding="utf-8")
        linhas.append(f"\nRelatório completo em {pasta.name}\\{_visivel(destino.name)}")
    except OSError:
        linhas.append(f"\nErro: não foi possível gravar o relatório na pasta {pasta.name}")
    return "\n".join(linhas)


def abrir(analisar, raiz: Path = RAIZ) -> int:
    """Mostra a lista de e-mails até a pessoa sair. Recebe a função que faz a análise."""
    posicao = 0
    while True:
        titulo = "Escolha o e-mail (setas para mover, Enter para analisar, Esc para sair)"
        emails = listar(raiz / "emails")
        sao_exemplos = not emails
        if sao_exemplos:
            emails = listar(raiz / "exemplos")
            titulo = f"A pasta emails está vazia. Coloque nela os seus arquivos .eml.\n\nExemplos para testar. {titulo}"
        if not emails:
            print("A pasta emails está vazia. Coloque nela os seus arquivos .eml.")
            return 0

        posicao = min(posicao, len(emails) - 1)  # algum e-mail pode ter sido apagado
        escolhido = escolher(titulo, [arquivo.name for arquivo in emails], posicao)
        if escolhido is None:
            return 0
        posicao = escolhido

        servidor = SERVIDOR_DOS_EXEMPLOS
        if not sao_exemplos:
            lugar = escolher("Onde você recebeu este e-mail? (Esc para voltar)", list(SERVIDORES))
            if lugar is None:
                continue
            servidor = list(SERVIDORES.values())[lugar]

        limpar_tela()
        print(_analisar_e_gravar(analisar, emails[posicao], servidor, raiz / "relatorios"))
        print("\nEnter para voltar à lista, Esc para sair")
        tecla = ""
        while tecla not in ("enter", "esc"):
            tecla = ler_tecla()
        if tecla == "esc":
            return 0
