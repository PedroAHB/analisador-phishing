import hashlib
import unittest
from pathlib import Path

from analisador import Link, ler_autenticacao, ler_email

EXEMPLOS = Path(__file__).parent / "exemplos"
MX = "mx.destino.example"


def exemplo(nome):
    return (EXEMPLOS / nome).read_bytes()


class Autenticacao(unittest.TestCase):
    def test_usa_o_cabecalho_do_topo(self):
        valores = [f"{MX}; spf=fail; dkim=none; dmarc=fail", f"{MX}; dmarc=pass"]
        self.assertEqual(
            ler_autenticacao(valores, MX),
            {"spf": "fail", "dkim": "none", "dmarc": "fail"},
        )

    def test_ignora_servidor_desconhecido(self):
        self.assertIsNone(ler_autenticacao(["mx.mal.example; dmarc=pass"], MX))

    def test_pula_o_desconhecido_e_usa_o_confiavel(self):
        valores = ["mx.mal.example; dmarc=pass", f"{MX}; dmarc=fail"]
        self.assertEqual(ler_autenticacao(valores, MX)["dmarc"], "fail")

    def test_sem_servidor_confiavel_nao_confirma(self):
        self.assertIsNone(ler_autenticacao([f"{MX}; dmarc=pass"], None))

    def test_cabecalho_sem_nome_do_servidor(self):
        self.assertIsNone(ler_autenticacao(["spf=pass smtp.mailfrom=x.example"], MX))

    def test_aceita_numero_de_versao(self):
        self.assertEqual(ler_autenticacao([f"{MX} 1; dmarc=pass"], MX)["dmarc"], "pass")

    def test_ignora_maiusculas(self):
        self.assertEqual(ler_autenticacao(["MX.Destino.Example; DMARC=Fail"], MX)["dmarc"], "fail")

    def test_nao_acredita_em_comentario_nem_aspas(self):
        valor = f'{MX}; spf=fail (x; dmarc=pass) smtp.mailfrom="a; dmarc=pass"@x.example'
        self.assertEqual(ler_autenticacao([valor], MX)["dmarc"], "ausente")

    def test_nao_acredita_em_comentario_aninhado_ou_sem_fim(self):
        for valor in (f"{MX}; spf=fail (a (b) ; dmarc=pass)", f"{MX}; spf=fail (a; dmarc=pass"):
            with self.subTest(valor):
                self.assertEqual(ler_autenticacao([valor], MX)["dmarc"], "ausente")

    def test_uma_assinatura_dkim_valida_basta(self):
        valor = f"{MX}; dkim=fail header.d=a.example; dkim=pass header.d=b.example"
        self.assertEqual(ler_autenticacao([valor], MX)["dkim"], "pass")


class Cabecalhos(unittest.TestCase):
    def test_identificacao(self):
        dados = exemplo("falso-banco.eml")
        email = ler_email(dados, MX)
        self.assertEqual(email.nome_remetente, "Banco Exemplo")
        self.assertEqual(email.remetente, "aviso@banco.example")
        self.assertEqual(email.destinatarios, ["ana@destino.example"])
        self.assertEqual(email.assunto, "Sua conta será bloqueada hoje")
        self.assertEqual(email.data, "Tue, 15 Dec 2026 03:12:00 +0000")
        self.assertEqual(email.return_path, "envio@mal.example")
        self.assertEqual(email.message_id, "<7f3a@envio.mal.example>")
        self.assertEqual(email.sha256, hashlib.sha256(dados).hexdigest())
        self.assertEqual(email.avisos, [])

    def test_reply_to(self):
        self.assertEqual(ler_email(exemplo("newsletter.eml")).reply_to, ["atendimento@suporte.example"])
        self.assertEqual(ler_email(exemplo("legitimo.eml")).reply_to, [])

    def test_autenticacao_do_servidor_confiavel(self):
        email = ler_email(exemplo("falso-banco.eml"), MX)
        self.assertTrue(email.autenticacao_confiavel)
        self.assertEqual(email.autenticacao, {"spf": "pass", "dkim": "none", "dmarc": "fail"})

    def test_autenticacao_nao_confirmada(self):
        for nome, servidor in (("falso-banco.eml", None), ("autenticacao-forjada.eml", MX)):
            with self.subTest(nome):
                email = ler_email(exemplo(nome), servidor)
                self.assertFalse(email.autenticacao_confiavel)
                self.assertEqual(email.autenticacao, {})
                self.assertEqual(len(email.autenticacao_bruta), 1)

    def test_caminho_do_mais_novo_ao_mais_antigo(self):
        caminho = ler_email(exemplo("falso-banco.eml")).caminho
        self.assertEqual(len(caminho), 2)
        self.assertIn("by mx.destino.example", caminho[0])
        self.assertIn("by envio.mal.example", caminho[1])

    def test_nome_que_imita_endereco_nao_vira_remetente(self):
        email = ler_email(b"From: =?utf-8?q?Banco_=3Cx=40banco.example=3E?= <z@mal.example>\n\n")
        self.assertEqual(email.nome_remetente, "Banco <x@banco.example>")
        self.assertEqual(email.remetente, "z@mal.example")

    def test_remetente_invalido(self):
        for valor in (b"a@b@c.example", b"<>", b""):
            with self.subTest(valor):
                email = ler_email(b"From: " + valor + b"\nSubject: x\n\n")
                self.assertEqual(email.remetente, "")
                self.assertEqual(email.avisos, ["Remetente não identificado"])

    def test_remetente_invalido_mantem_o_texto_original(self):
        email = ler_email(b"From: Banco Exemplo <aviso@>\n\n")
        self.assertIn("Banco Exemplo", email.nome_remetente)
        self.assertEqual(email.remetente, "")

    def test_mais_de_um_remetente(self):
        for dados in (b"From: a@x.example, b@y.example\n\n", b"From: a@x.example\nFrom: b@y.example\n\n"):
            with self.subTest(dados):
                email = ler_email(dados)
                self.assertEqual(email.remetente, "a@x.example")
                self.assertEqual(email.avisos, ["Mais de um remetente"])

    def test_recusa_o_que_nao_e_email(self):
        for dados in (b"isto nao e email", b"", bytes(range(256))):
            with self.subTest(dados), self.assertRaises(ValueError):
                ler_email(dados)


def com_html(corpo, charset="utf-8"):
    cabecalho = f"From: a@x.example\nContent-Type: text/html; charset={charset}\n\n"
    return cabecalho.encode() + (corpo if isinstance(corpo, bytes) else corpo.encode())


def com_partes(*partes, tipo="mixed"):
    inicio = f'From: a@x.example\nContent-Type: multipart/{tipo}; boundary="p"\n\n'
    return (inicio + "".join(f"--p\n{parte}\n" for parte in partes) + "--p--\n").encode()


class Texto(unittest.TestCase):
    def test_tira_marcacao_script_e_estilo(self):
        corpo = "<title>t</title><style>p{}</style><script>x()</script><p>Olá,  <b>Ana</b></p><p>Tudo bem?</p>"
        self.assertEqual(ler_email(com_html(corpo)).texto, "Olá, Ana\nTudo bem?")

    def test_html_tem_preferencia_sobre_texto_simples(self):
        email = ler_email(com_partes(
            "Content-Type: text/plain\n\nversao simples",
            "Content-Type: text/html\n\n<p>versao html</p>",
            tipo="alternative",
        ))
        self.assertEqual(email.texto, "versao html")
        self.assertEqual(email.avisos, ["Há também uma versão em texto simples"])

    def test_so_texto_simples(self):
        email = ler_email(exemplo("falsa-cobranca.eml"))
        self.assertTrue(email.texto.startswith("Bom dia. Segue em anexo"))
        self.assertEqual(email.avisos, [])

    def test_codificacao_que_nao_existe(self):
        for charset in ("nao-existe", "hex", "ascii"):
            with self.subTest(charset):
                self.assertTrue(ler_email(com_html(b"<p>ol\xe1</p>", charset)).texto.startswith("ol"))


class Links(unittest.TestCase):
    def links(self, corpo):
        return ler_email(com_html(corpo)).links

    def test_texto_e_destino(self):
        self.assertEqual(
            self.links('<a href="https://x.example/a"><b>Clique</b>\n aqui</a>'),
            [Link("Clique aqui", "https://x.example/a", "x.example")],
        )

    def test_formulario(self):
        self.assertEqual(
            self.links('<form action="https://x.example/p"><input></form>'),
            [Link("(formulário)", "https://x.example/p", "x.example")],
        )

    def test_url_no_texto_simples(self):
        email = ler_email(b"From: a@x.example\n\nVeja https://x.example/a.")
        self.assertEqual(email.links, [Link("https://x.example/a", "https://x.example/a", "x.example")])

    def test_texto_simples_so_acrescenta_link_novo(self):
        email = ler_email(com_partes(
            "Content-Type: text/plain\n\nhttps://x.example/a https://y.example/b",
            'Content-Type: text/html\n\n<a href="https://x.example/a">Veja</a>',
            tipo="alternative",
        ))
        self.assertEqual([link.url for link in email.links], ["https://x.example/a", "https://y.example/b"])

    def test_url_malformada_fica_na_lista_sem_dominio(self):
        self.assertEqual(self.links('<a href="https://[ruim">x</a>'), [Link("x", "https://[ruim", "")])

    def test_dominio_como_o_navegador_entende(self):
        casos = {
            "https://banco.example@mal.example/": "mal.example",
            "https://Mal.Example.:8080/": "mal.example",
            "https:\\\\mal.example\\a": "mal.example",
            " ht\ntps://mal.example/ ": "mal.example",
            "//mal.example/a": "mal.example",
        }
        for url, dominio in casos.items():
            with self.subTest(url):
                self.assertEqual([link.dominio for link in self.links(f'<a href="{url}">x</a>')], [dominio])

    def test_ignora_o_que_nao_abre_pagina(self):
        corpo = "".join(f'<a href="{url}">x</a>' for url in ("mailto:a@x.example", "TEL:123", "#topo", "", "cid:1"))
        self.assertEqual(self.links(corpo + "<a>x</a>"), [])

    def test_link_repetido_aparece_uma_vez(self):
        self.assertEqual(len(self.links('<a href="https://x.example/">x</a>' * 3)), 1)

    def test_link_sem_fechamento(self):
        self.assertEqual(
            [link.texto for link in self.links('<a href="https://x.example/1">um <a href="https://x.example/2">dois')],
            ["um", "dois"],
        )


class Anexos(unittest.TestCase):
    def test_nome_tamanho_e_hash(self):
        conteudo = b"Arquivo de teste inofensivo."
        [anexo] = ler_email(exemplo("falsa-cobranca.eml")).anexos
        self.assertEqual(anexo.nome, "boleto.pdf.exe")
        self.assertEqual(anexo.tipo, "application/octet-stream")
        self.assertEqual(anexo.tamanho, len(conteudo))
        self.assertEqual(anexo.sha256, hashlib.sha256(conteudo).hexdigest())

    def test_imagem_embutida(self):
        email = ler_email(com_partes(
            "Content-Type: text/html\n\n<p>oi</p>",
            'Content-Type: image/png; name="logo.png"\nContent-Disposition: inline\n\nx',
        ))
        self.assertEqual([anexo.nome for anexo in email.anexos], ["logo.png"])

    def test_html_anexado_nao_se_mistura_com_o_corpo(self):
        email = ler_email(com_partes(
            "Content-Type: text/plain\n\ncorpo",
            'Content-Type: text/html\nContent-Disposition: attachment; filename="a.html"\n\n<a href="https://x.example">x</a>',
        ))
        self.assertEqual((email.texto, email.links), ("corpo", []))
        self.assertEqual([(anexo.nome, anexo.tipo) for anexo in email.anexos], [("a.html", "text/html")])

    def test_email_anexado_nao_e_analisado(self):
        email = ler_email(com_partes(
            "Content-Type: text/plain\n\nveja o anexo",
            'Content-Type: message/rfc822\nContent-Disposition: attachment; filename="o.eml"\n\nSubject: x\n\nhttps://x.example',
        ))
        self.assertEqual(email.links, [])
        self.assertEqual([(a.nome, a.tipo, a.sha256) for a in email.anexos], [("o.eml", "message/rfc822", "")])
        self.assertEqual(email.avisos, ["Há um e-mail anexado, que não foi analisado"])


if __name__ == "__main__":
    unittest.main()
