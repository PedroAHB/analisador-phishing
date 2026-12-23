import contextlib
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import menu
from analisador import analisar, main

EXEMPLOS = Path(__file__).parent / "exemplos"


class Desenhar(unittest.TestCase):
    def test_seta_na_opcao_escolhida(self):
        self.assertEqual(menu.desenhar(["a.eml", "b.eml"], 1, 10, 80), "    a.eml\n  > b.eml")

    def test_lista_maior_que_a_tela_acompanha_a_seta(self):
        opcoes = [f"{numero}.eml" for numero in range(50)]
        for posicao in (0, 25, 49):
            with self.subTest(posicao=posicao):
                linhas = menu.desenhar(opcoes, posicao, 10, 80).split("\n")
                self.assertEqual(len(linhas), 10)
                self.assertIn(f"  > {posicao}.eml", linhas)

    def test_nome_longo_cabe_em_uma_linha(self):
        self.assertLess(len(menu.desenhar(["a" * 300], 0, 10, 40)), 40)

    def test_nome_do_arquivo_nao_controla_o_terminal(self):
        # o assunto do golpe vira o nome do arquivo
        desenho = menu.desenhar(["a\x9b2J\u202elme.eml"], 0, 10, 80)
        self.assertEqual(desenho, "  > a?2J?lme.eml")


class Menu(unittest.TestCase):
    def setUp(self):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        self.raiz = Path(pasta.name)
        (self.raiz / "emails").mkdir()

    def guardar(self, exemplo, pasta="emails", nome=None):
        (self.raiz / pasta).mkdir(exist_ok=True)
        shutil.copy(EXEMPLOS / exemplo, self.raiz / pasta / (nome or exemplo))

    def usar(self, *teclas):
        """Abre o menu, aperta as teclas e devolve o que apareceu na tela."""
        tela = io.StringIO()
        with (
            patch("menu.ler_tecla", side_effect=teclas),
            patch("menu.limpar_tela"),
            contextlib.redirect_stdout(tela),
        ):
            self.assertEqual(menu.abrir(analisar, self.raiz), 0)
        return tela.getvalue()

    def relatorio(self, nome):
        return (self.raiz / "relatorios" / nome).read_text(encoding="utf-8")

    def test_escolhe_com_as_setas(self):
        self.guardar("legitimo.eml", nome="a.eml")
        self.guardar("falsa-cobranca.eml", nome="b.eml")
        tela = self.usar("baixo", "enter", "enter", "esc")
        self.assertIn("b.eml: Suspeito", tela)
        self.assertIn("Forte: Anexo perigoso", tela)
        self.assertIn("Fraco: Reply-To em outro domínio", tela)
        self.assertIn("**Veredito:** Suspeito", self.relatorio("b.txt"))
        self.assertFalse((self.raiz / "relatorios" / "a.txt").exists())

    def test_seta_para_cima_na_primeira_vai_para_a_ultima(self):
        self.guardar("legitimo.eml", nome="a.eml")
        self.guardar("legitimo.eml", nome="b.eml")
        self.assertIn("b.eml: Sem sinais", self.usar("cima", "enter", "enter", "esc"))

    def test_tecla_desconhecida_nao_faz_nada(self):
        self.guardar("legitimo.eml")
        self.assertIn("legitimo.eml: Sem sinais", self.usar("", "enter", "enter", "", "esc"))

    def test_gmail_usa_o_servidor_do_gmail_e_outro_servico_nao_confia_em_nenhum(self):
        dados = (EXEMPLOS / "falso-banco.eml").read_bytes().replace(b"mx.destino.example", b"mx.google.com")
        (self.raiz / "emails" / "a.eml").write_bytes(dados)
        self.assertIn("a.eml: Provável phishing", self.usar("enter", "enter", "esc"))
        self.assertIn("a.eml: Suspeito", self.usar("enter", "baixo", "enter", "esc"))
        self.assertIn("não confirmado", self.relatorio("a.txt"))

    def test_sem_sinais_nunca_diz_seguro(self):
        self.guardar("legitimo.eml")
        self.assertIn("não quer dizer que o e-mail é seguro", self.usar("enter", "enter", "esc"))

    def test_volta_para_a_lista_depois_do_resultado(self):
        self.guardar("legitimo.eml", nome="a.eml")
        self.guardar("legitimo.eml", nome="b.eml")
        tela = self.usar("enter", "enter", "enter", "baixo", "enter", "enter", "esc")
        self.assertIn("a.eml: Sem sinais", tela)
        self.assertIn("b.eml: Sem sinais", tela)

    def test_esc_na_pergunta_volta_para_a_lista(self):
        self.guardar("legitimo.eml")
        self.assertNotIn("Sem sinais", self.usar("enter", "esc", "esc"))

    def test_pasta_vazia_oferece_os_exemplos(self):
        self.guardar("falso-banco.eml", pasta="exemplos")
        tela = self.usar("enter", "esc")  # sem perguntar onde recebeu
        self.assertIn("A pasta emails está vazia", tela)
        self.assertIn("falso-banco.eml: Provável phishing", tela)

    def test_tela_inicial_apresenta_o_projeto_e_ensina_a_usar(self):
        self.guardar("legitimo.eml")
        tela = self.usar("esc")
        self.assertIn("ANALISADOR DE PHISHING", tela)
        self.assertIn("Não abre links nem anexos", tela)
        self.assertIn("Como usar", tela)
        self.assertIn("Seus e-mails (1)", tela)

    def test_tela_inicial_cabe_na_janela(self):
        for exemplos in (False, True):
            with self.subTest(exemplos=exemplos):
                for numero in range(50):
                    self.guardar("legitimo.eml", pasta="exemplos" if exemplos else "emails", nome=f"{numero}.eml")
                with patch("shutil.get_terminal_size", return_value=os.terminal_size((80, 25))):
                    linhas = self.usar("esc").split("\n")
                self.assertLessEqual(len(linhas), 25)
                self.assertLess(max(map(len, linhas)), 80)
                shutil.rmtree(self.raiz / "emails", ignore_errors=True)

    def test_sem_nenhum_email(self):
        (self.raiz / "emails").rmdir()
        self.assertIn("A pasta emails está vazia", self.usar())

    def test_so_lista_eml(self):
        self.guardar("legitimo.eml", nome="B.EML")
        (self.raiz / "emails" / "LEIA-ME.txt").write_text("leia")
        self.assertEqual([arquivo.name for arquivo in menu.listar(self.raiz / "emails")], ["B.EML"])

    def test_arquivo_com_problema_nao_derruba_o_menu(self):
        (self.raiz / "emails" / "a.eml").write_bytes(b"")
        tela = self.usar("enter", "enter", "enter", "esc")
        self.assertIn("Erro:", tela)
        self.assertFalse((self.raiz / "relatorios" / "a.txt").exists())

    def test_relatorio_que_nao_pode_ser_gravado(self):
        self.guardar("legitimo.eml")
        (self.raiz / "relatorios").write_text("um arquivo no lugar da pasta")
        self.assertIn("Erro: não foi possível gravar", self.usar("enter", "enter", "esc"))


class LerTecla(unittest.TestCase):
    def ler(self, *letras):
        with patch.dict("sys.modules", msvcrt=unittest.mock.Mock(getwch=unittest.mock.Mock(side_effect=letras))):
            return menu.ler_tecla()

    def test_teclas(self):
        for letras, tecla in (
            (("\xe0", "H"), "cima"),
            (("\xe0", "P"), "baixo"),
            (("\x00", "H"), "cima"),  # teclado numérico
            (("\r",), "enter"),
            (("\x1b",), "esc"),
            (("H",), ""),
            (("\xe0", "K"), ""),
        ):
            with self.subTest(letras=letras):
                self.assertEqual(self.ler(*letras), tecla)

    def test_ctrl_c_interrompe(self):
        with self.assertRaises(KeyboardInterrupt):
            self.ler("\x03")


class AbrirSemArquivo(unittest.TestCase):
    def test_sem_terminal_explica_o_comando(self):
        erro = io.StringIO()  # sem terminal, ninguém veria o menu
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(erro):
            with self.assertRaises(SystemExit):
                main([])
        self.assertIn("informe o arquivo", erro.getvalue())

    def test_opcao_sem_arquivo_nao_abre_o_menu(self):
        with patch("menu.abrir") as abrir, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["--saida", "relatorio.txt"])
        abrir.assert_not_called()

    def test_ctrl_c_fecha_sem_erro(self):
        with patch("menu.disponivel", return_value=True), patch("menu.abrir", side_effect=KeyboardInterrupt):
            self.assertEqual(main([]), 0)


if __name__ == "__main__":
    unittest.main()
