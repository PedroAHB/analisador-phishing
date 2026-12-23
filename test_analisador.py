import contextlib
import hashlib
import io
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from analisador import (
    Anexo,
    Email,
    Link,
    bloco,
    desarmar,
    gerar_relatorio,
    ler_autenticacao,
    ler_email,
    main,
    neutralizar,
)
import sinais
from sinais import (
    PROVAVEL,
    SEM_SINAIS,
    SUSPEITO,
    avaliar,
    dominio_mostrado,
    dominio_do_endereco,
    dominios_diferentes,
    dominios_no_texto,
    e_ip,
    mesmo_dominio,
    nome_da_empresa,
    sinal_anexo_perigoso,
    sinal_dmarc,
    sinal_empresa_da_vitima,
    sinal_link_disfarcado,
    sinal_link_suspeito,
    sinal_nome_remetente,
    sinal_reply_to,
    sinal_spf_dkim,
    sinal_vitima_no_link,
)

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

    def test_aspas_e_parenteses_do_atacante_nao_escondem_a_falha(self):
        for resultado in (
            'spf=pass (helo "x) smtp.helo=x; dmarc=fail (p="none)',  # aspas soltas em dois comentários
            'spf=pass (domain of "a(b"@mal.example); dmarc=fail',
            'spf=pass smtp.mailfrom="a;(b"@mal.example; dmarc=fail',
            'spf=pass smtp.helo=x"; dmarc=fail',
        ):
            with self.subTest(resultado):
                self.assertEqual(ler_autenticacao([f"{MX}; {resultado}"], MX)["dmarc"], "fail")

    def test_milhares_de_parenteses_nao_travam(self):
        inicio = time.perf_counter()
        ler_autenticacao([f"{MX}; " + "(" * 20_000 + ")" * 20_000], MX)
        self.assertLess(time.perf_counter() - inicio, 0.5)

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

    def test_delivered_to_sem_endereco_e_ignorado(self):
        email = ler_email(b"From: a@b.example\nDelivered-To: \nDelivered-To: Ana@destino.example\n\noi")
        self.assertEqual(email.destinatarios, ["ana@destino.example"])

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
        self.assertEqual(email.avisos, [
            "Há também uma versão em texto simples, que não aparece neste relatório e pode ser diferente",
        ])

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

    def test_url_escrita_no_html_fora_de_um_link(self):
        self.assertEqual(
            self.links('<p>Acesse https://x.example/a</p><p>ou <a href="https://y.example/">https://z.example</a></p>'),
            [
                Link("https://x.example/a", "https://x.example/a", "x.example"),
                Link("https://z.example", "https://y.example/", "y.example"),
            ],
        )

    def test_quebra_de_linha_separa_as_palavras_do_link(self):
        for corpo in ("loja.example<br>Compre", "<div>loja.example</div><div>Compre</div>"):
            with self.subTest(corpo):
                [link] = self.links(f'<a href="https://loja.example/">{corpo}</a>')
                self.assertEqual(link.texto, "loja.example Compre")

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
            "https:/mal.example/a": "mal.example",
            "HTTPS:mal.example/a": "mal.example",
            "https:///mal.example/a": "mal.example",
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

    def test_aviso_de_entrega_nao_ganha_hash_de_arquivo_vazio(self):
        email = ler_email(com_partes("Content-Type: message/delivery-status\n\nReporting-MTA: dns; x.example\n"))
        self.assertEqual(email.anexos, [Anexo("", "message/delivery-status")])


class Neutralizacao(unittest.TestCase):
    def test_desarma_links_e_enderecos(self):
        casos = {
            "https://mal.example/a": "hxxps://mal[.]example/a",
            "HTtpS://mal.example": "hxxpS://mal[.]example",
            "a@mal.example": "a@mal[.]example",
            "www.mal.example": "www[.]mal[.]example",
            "https:/mal.example": "hxxps:/mal[.]example",
            "https:\\\\mal.example": "hxxps:\\\\mal[.]example",
            "Veja https://mal.example.": "Veja hxxps://mal[.]example.",
            "R$ 1.500,00": "R$ 1.500,00",
        }
        for entrada, saida in casos.items():
            with self.subTest(entrada):
                self.assertEqual(desarmar(entrada), saida)

    def test_texto_enorme_sem_espacos_nao_trava(self):
        inicio = time.perf_counter()
        desarmar("a" * 20_000)
        self.assertLess(time.perf_counter() - inicio, 0.5)

    def test_neutraliza_markdown(self):
        self.assertEqual(neutralizar("a`b\nc"), "`a'b c`")
        self.assertEqual(neutralizar(" \n"), "(vazio)")

    def test_mostra_caractere_que_inverte_o_texto(self):
        self.assertEqual(neutralizar("boleto\u202efdp.exe"), "`boleto[U+202E]fdp.exe`")

    def test_bloco_nao_pode_ser_fechado_pelo_email(self):
        self.assertEqual(bloco("a\n```\n![x](https://mal.example/i.png)").count("```"), 2)

    def test_bytes_invalidos_podem_ser_gravados(self):
        neutralizar("ol\udce1 🔒").encode("utf-8")
        bloco("ol\udce1 🔒").encode("utf-8")


class Relatorio(unittest.TestCase):
    def test_nada_do_email_escapa_do_codigo(self):
        veneno = "`![x](https://mal.example/i.png)\n```\n<img src=https://mal.example>"
        email = Email(
            assunto=veneno, data=veneno, message_id=veneno, return_path=veneno,
            nome_remetente=veneno, remetente=veneno, reply_to=[veneno], destinatarios=[veneno],
            autenticacao={"spf": veneno, "dkim": veneno, "dmarc": veneno}, autenticacao_confiavel=True,
            autenticacao_bruta=[veneno], caminho=[veneno], texto=veneno,
            links=[Link(veneno, veneno, veneno)], anexos=[Anexo(veneno, veneno, 1, "ab")],
        )
        relatorio = gerar_relatorio(email, "Suspeito", [("Sinal A", veneno)], [("Sinal B", veneno)])
        fora = re.sub(r"^```text\n.*?^```$", "", relatorio, flags=re.DOTALL | re.MULTILINE)
        fora = re.sub(r"`[^`\n]*`", "", fora)
        for proibido in ("mal", "](", "://", "<img", "`"):
            with self.subTest(proibido):
                self.assertNotIn(proibido, fora)
        self.assertNotIn("http", relatorio)

    def test_secoes_e_veredito(self):
        email = ler_email(exemplo("falso-banco.eml"), MX)
        relatorio = gerar_relatorio(email, "Suspeito", [("DMARC falhou", "motivo um")], [])
        self.assertIn("\n**Veredito:** Suspeito\n", relatorio)
        self.assertIn("- **Forte:** DMARC falhou. `motivo um`", relatorio)
        self.assertEqual(
            re.findall(r"^## (.+)$", relatorio, re.MULTILINE),
            ["Identificação", "Autenticação", "Caminho", "Texto da mensagem", "Links", "Anexos", "O que fazer"],
        )
        self.assertIn("DMARC: `fail`", relatorio)
        self.assertNotIn("não confirmado", relatorio)

    def test_autenticacao_nao_confirmada(self):
        relatorio = gerar_relatorio(ler_email(exemplo("autenticacao-forjada.eml"), MX), "Suspeito", [], [])
        self.assertIn("não confirmado", relatorio)
        self.assertNotIn("DMARC: `pass`", relatorio)
        self.assertIn("mx.mal.example", relatorio)

    def test_texto_longo_e_cortado(self):
        relatorio = gerar_relatorio(Email(texto="x" * 3001), "Suspeito", [], [])
        self.assertNotIn("x" * 3001, relatorio)
        self.assertIn("x" * 3000, relatorio)
        self.assertIn("cortado em 3.000 caracteres", relatorio)

    def test_caracteres_invisiveis_sao_retirados_e_contados(self):
        relatorio = gerar_relatorio(Email(texto="se\u00adnha\u200b"), "Suspeito", [], [])
        self.assertIn("\nsenha\n", relatorio)
        self.assertIn("2 caracteres invisíveis", relatorio)

    def test_avisos_e_email_anexado(self):
        email = Email(avisos=["Mais de um remetente"], anexos=[Anexo("o.eml", "message/rfc822")])
        relatorio = gerar_relatorio(email, "Suspeito", [], [])
        self.assertIn("**Atenção:** Mais de um remetente", relatorio)
        self.assertIn("hash não calculado", relatorio)


class MesmoDominio(unittest.TestCase):
    def test_iguais(self):
        self.assertTrue(mesmo_dominio("loja.com", "loja.com"))

    def test_maiusculas_nao_importam(self):
        self.assertTrue(mesmo_dominio("LOJA.com", "loja.com"))

    def test_subdominio_nos_dois_sentidos(self):
        self.assertTrue(mesmo_dominio("mail.loja.com", "loja.com"))
        self.assertTrue(mesmo_dominio("loja.com", "mail.loja.com"))

    def test_nome_parecido_nao_e_subdominio(self):
        self.assertFalse(mesmo_dominio("falsaloja.com", "loja.com"))
        self.assertFalse(mesmo_dominio("loja.com.mal.example", "loja.com"))

    def test_subdominios_irmaos_contam_como_diferentes(self):
        self.assertFalse(mesmo_dominio("a.loja.com", "b.loja.com"))

    def test_vazio_nao_e_igual_a_nada(self):
        self.assertFalse(mesmo_dominio("", "loja.com"))
        self.assertFalse(mesmo_dominio("loja.com", ""))
        self.assertFalse(mesmo_dominio("", ""))


class SinalReplyTo(unittest.TestCase):
    def sinal(self, *reply_to, remetente="a@banco.example"):
        return sinal_reply_to(Email(remetente=remetente, reply_to=list(reply_to)))

    def test_resposta_para_outro_dominio(self):
        self.assertIn("b@mal.example", self.sinal("b@mal.example") or "")

    def test_procura_em_todos_os_enderecos(self):
        self.assertIn("b@mal.example", self.sinal("a@banco.example", "b@mal.example") or "")

    def test_sem_reply_to(self):
        self.assertIsNone(self.sinal())

    def test_subdominio_do_remetente(self):
        self.assertIsNone(self.sinal("b@mail.banco.example"))

    def test_remetente_nao_identificado(self):
        self.assertIsNone(self.sinal("b@mal.example", remetente=""))


def com_autenticacao(spf="pass", dkim="pass", dmarc="pass"):
    return Email(autenticacao={"spf": spf, "dkim": dkim, "dmarc": dmarc}, autenticacao_confiavel=True)


class SinalSpfDkim(unittest.TestCase):
    def test_spf_falhou(self):
        for resultado in ("fail", "softfail"):
            with self.subTest(resultado):
                self.assertIn("SPF", sinal_spf_dkim(com_autenticacao(spf=resultado)) or "")

    def test_dkim_falhou(self):
        self.assertIn("DKIM", sinal_spf_dkim(com_autenticacao(dkim="fail")) or "")

    def test_dominio_sem_dmarc(self):
        self.assertIn("SPF", sinal_spf_dkim(com_autenticacao(spf="fail", dmarc="none")) or "")

    def test_tudo_certo(self):
        self.assertIsNone(sinal_spf_dkim(com_autenticacao()))

    def test_ausencia_de_resultado_nao_e_falha(self):
        self.assertIsNone(sinal_spf_dkim(com_autenticacao(spf="none", dkim="none", dmarc="none")))

    def test_falha_de_dmarc_ja_e_outro_sinal(self):
        self.assertIsNone(sinal_spf_dkim(com_autenticacao(spf="fail", dkim="fail", dmarc="fail")))

    def test_resultado_nao_confirmado(self):
        self.assertIsNone(sinal_spf_dkim(Email()))


class SinalDmarc(unittest.TestCase):
    def test_dmarc_falhou(self):
        self.assertIn("DMARC", sinal_dmarc(com_autenticacao(dmarc="fail")) or "")

    def test_outros_resultados_nao_sao_falha(self):
        for resultado in ("pass", "none", "ausente", "permerror"):
            with self.subTest(resultado):
                self.assertIsNone(sinal_dmarc(com_autenticacao(dmarc=resultado)))

    def test_resultado_nao_confirmado(self):
        self.assertIsNone(sinal_dmarc(Email()))


class DominiosDiferentes(unittest.TestCase):
    def test_compara_os_dois_dominios(self):
        self.assertTrue(dominios_diferentes("banco.example", "mal.example"))
        self.assertFalse(dominios_diferentes("mail.banco.example", "banco.example"))

    def test_sem_um_dos_dominios_nao_afirma_nada(self):
        self.assertFalse(dominios_diferentes("", "mal.example"))
        self.assertFalse(dominios_diferentes("banco.example", ""))

    def test_dominio_do_endereco(self):
        self.assertEqual(dominio_do_endereco("ana@loja.example"), "loja.example")
        self.assertEqual(dominio_do_endereco(""), "")


class DominiosNoTexto(unittest.TestCase):
    def test_encontra_dominios(self):
        casos = {
            "suporte@banco.example": ["banco.example"],
            "Acesse banco.example.": ["banco.example"],
            "joao.silva@mail.loja.com.br": ["mail.loja.com.br"],
            "joao.silva+x@loja.example": ["loja.example"],
            "a.example e b.example": ["a.example", "b.example"],
            "ban\u00adco\u200b.example": ["banco.example"],  # com caracteres invisíveis
        }
        for texto, dominios in casos.items():
            with self.subTest(texto):
                self.assertEqual(dominios_no_texto(texto), dominios)

    def test_texto_sem_dominio(self):
        for texto in ("Banco Exemplo", "Dr. Silva", "Loja S.A.", "versão 2.0", ""):
            with self.subTest(texto):
                self.assertEqual(dominios_no_texto(texto), [])

    def test_texto_enorme_nao_trava(self):
        inicio = time.perf_counter()
        for texto in ("a" * 50_000, "a." * 25_000, "a.b" * 20_000 + "@"):
            dominios_no_texto(texto)
        self.assertLess(time.perf_counter() - inicio, 0.5)


class SinalNomeRemetente(unittest.TestCase):
    def sinal(self, nome, remetente="x@mal.example"):
        return sinal_nome_remetente(Email(nome_remetente=nome, remetente=remetente))

    def test_nome_com_endereco_de_outro_dominio(self):
        self.assertIn("banco.example", self.sinal("suporte@banco.example") or "")

    def test_nome_com_dominio_de_outro(self):
        self.assertIn("banco.example", self.sinal("banco.example") or "")

    def test_nome_comum(self):
        self.assertIsNone(self.sinal("Banco Exemplo"))
        self.assertIsNone(self.sinal("Dr. Silva"))

    def test_nome_com_o_proprio_endereco_ou_dominio(self):
        self.assertIsNone(self.sinal("x@mal.example"))
        self.assertIsNone(self.sinal("mal.example", remetente="x@mail.mal.example"))

    def test_remetente_nao_identificado(self):
        self.assertIsNone(self.sinal("banco.example", remetente=""))


class SinalAnexoPerigoso(unittest.TestCase):
    def sinal(self, *nomes, tipo="application/octet-stream"):
        return sinal_anexo_perigoso(Email(anexos=[Anexo(nome, tipo) for nome in nomes]))

    def test_tipo_perigoso(self):
        for nome in ("nota.exe", "nota.EXE", "nota.exe ", "nota.exe.", "fatura.html", "planilha.xlsm"):
            with self.subTest(nome):
                self.assertIn("perigoso", self.sinal(nome) or "")

    def test_extensao_dupla(self):
        self.assertIn("extensão dupla", self.sinal("boleto.pdf.exe") or "")

    def test_pagina_html_sem_nome(self):
        self.assertIn("HTML", self.sinal("", tipo="text/html") or "")

    def test_procura_em_todos_os_anexos(self):
        self.assertIn("nota.exe", self.sinal("logo.png", "nota.exe") or "")

    def test_anexo_comum(self):
        for nome in ("nota.pdf", "fotos.zip", "ata.v2.pdf", "exe", ""):
            with self.subTest(nome):
                self.assertIsNone(self.sinal(nome))

    def test_sem_anexo(self):
        self.assertIsNone(self.sinal())


class EnderecoIP(unittest.TestCase):
    def test_formas_que_o_navegador_trata_como_ip(self):
        for dominio in ("192.0.2.7", "3221225985", "0xc0000207", "192.0.519", "2001:db8::1"):
            with self.subTest(dominio):
                self.assertTrue(e_ip(dominio))

    def test_dominio_comum(self):
        for dominio in ("banco.example", "123.banco.example", "banco24.example", ""):
            with self.subTest(dominio):
                self.assertFalse(e_ip(dominio))


class SinalLinkSuspeito(unittest.TestCase):
    def sinal(self, *dominios):
        return sinal_link_suspeito(Email(links=[Link("Entrar", f"http://{d}/", d) for d in dominios]))

    def test_link_com_ip(self):
        for dominio in ("192.0.2.7", "3221225985"):
            with self.subTest(dominio):
                self.assertIn("endereço IP", self.sinal(dominio) or "")

    def test_letras_que_imitam_outras(self):
        # na segunda, a letra "а" é do alfabeto cirílico
        for dominio in ("xn--bnco-5qa.example", "b\u0430nco.example", "www.xn--bnco-5qa.example"):
            with self.subTest(dominio):
                self.assertIn("imitar", self.sinal(dominio) or "")

    def test_procura_em_todos_os_links(self):
        self.assertIn("192.0.2.7", self.sinal("banco.example", "192.0.2.7") or "")

    def test_link_comum(self):
        self.assertIsNone(self.sinal("banco.example"))

    def test_sem_dominio_ou_sem_link(self):
        self.assertIsNone(self.sinal(""))
        self.assertIsNone(self.sinal())


class NomeDaEmpresa(unittest.TestCase):
    def test_parte_do_dominio_que_da_nome_a_empresa(self):
        for dominio, nome in (
            ("empresa.example", "empresa"),
            ("Empresa.com.br", "empresa"),
            ("mail.empresa.com.br", "empresa"),
            ("www.ibm.com", "ibm"),
            ("localhost", ""),
            ("", ""),
        ):
            with self.subTest(dominio=dominio):
                self.assertEqual(nome_da_empresa(dominio), nome)


class SinalEmpresaDaVitima(unittest.TestCase):
    def sinal(self, nome, remetente="aviso@mal.example", destinatarios=("ana@empresa.example",)):
        return sinal_empresa_da_vitima(
            Email(nome_remetente=nome, remetente=remetente, destinatarios=list(destinatarios))
        )

    def test_nome_cita_a_empresa_e_o_email_vem_de_fora(self):
        for nome in ("Suporte Empresa", "EMPRESA - TI", "Webmail (empresa)", "Empre\u200bsa"):
            with self.subTest(nome=nome):
                motivo = self.sinal(nome)
                self.assertIsNotNone(motivo)
                self.assertIn("empresa", motivo.lower())
                self.assertIn("mal.example", motivo)

    def test_email_que_vem_da_propria_empresa(self):
        for remetente in ("ti@empresa.example", "ti@mail.empresa.example"):
            with self.subTest(remetente=remetente):
                self.assertIsNone(self.sinal("Suporte Empresa", remetente))

    def test_nome_sem_a_empresa(self):
        for nome in ("", "Suporte", "Empresarial Seguros"):  # empresarial não é empresa
            with self.subTest(nome=nome):
                self.assertIsNone(self.sinal(nome))

    def test_confere_todos_os_destinatarios(self):
        self.assertIsNotNone(self.sinal("Suporte Empresa", destinatarios=("bia@outra.example", "ana@empresa.example")))

    def test_sem_remetente_ou_sem_destinatario(self):
        self.assertIsNone(self.sinal("Suporte Empresa", remetente=""))
        self.assertIsNone(self.sinal("Suporte Empresa", destinatarios=()))
        self.assertIsNone(self.sinal("", destinatarios=("ana@localhost",)))

    def test_sinal_e_fraco(self):
        email = Email(nome_remetente="Suporte Empresa", remetente="aviso@mal.example", destinatarios=["ana@empresa.example"])
        self.assertEqual(avaliar(email)[0], SUSPEITO)


class SinalVitimaNoLink(unittest.TestCase):
    def sinal(self, *urls, destinatarios=("ana@destino.example",)):
        links = [Link("Entrar", url, "mal.example") for url in urls]
        return sinal_vitima_no_link(Email(destinatarios=list(destinatarios), links=links))

    def test_endereco_no_link(self):
        for fim in ("#ana@destino.example", "?e=ana%40destino.example", "?e=Ana@Destino.example"):
            with self.subTest(fim):
                self.assertIn("ana@destino.example", self.sinal("https://mal.example/" + fim) or "")

    def test_procura_em_todos_os_links_e_destinatarios(self):
        motivo = self.sinal(
            "https://mal.example/",
            "https://mal.example/#ana@destino.example",
            destinatarios=["rui@destino.example", "ana@destino.example"],
        )
        self.assertIn("ana@destino.example", motivo or "")

    def test_link_sem_o_endereco(self):
        self.assertIsNone(self.sinal("https://mal.example/#outra@destino.example"))

    def test_sem_destinatario_ou_sem_link(self):
        self.assertIsNone(self.sinal("https://mal.example/", destinatarios=[]))
        self.assertIsNone(self.sinal())


class DominioMostrado(unittest.TestCase):
    def test_texto_que_mostra_um_dominio(self):
        for texto in (
            "https://banco.example",
            "HTTPS://Banco.example/conta?id=1",
            "www.banco.example",
            "banco.example",
            "banco.example/conta",
            "Acesse https://banco.example agora",
            "https://banco.example/?e=ana@destino.example",
            "https://ban\u200bco.example",
        ):
            with self.subTest(texto):
                self.assertEqual(dominio_mostrado(texto), "banco.example")

    def test_texto_que_nao_mostra_um_dominio(self):
        for texto in ("Clique aqui", "boleto.pdf", "boleto.pdf\u200b", "fotos.zip", "ana@destino.example", "Central banco.example", ""):
            with self.subTest(texto):
                self.assertEqual(dominio_mostrado(texto), "")


class SinalLinkDisfarcado(unittest.TestCase):
    def sinal(self, *links):
        corpo = "".join(f'<a href="{destino}">{texto}</a>' for texto, destino in links)
        return sinal_link_disfarcado(ler_email(com_html(corpo)))

    def test_texto_mostra_outro_dominio(self):
        for texto in ("https://banco.example", "www.banco.example", "banco.example"):
            with self.subTest(texto):
                motivo = self.sinal((texto, "https://mal.example/login")) or ""
                self.assertIn("banco.example", motivo)
                self.assertIn("mal.example", motivo)

    def test_destino_finge_ser_o_banco(self):
        motivo = self.sinal(("https://banco.example", "https://banco.example@mal.example/"))
        self.assertIn("mal.example", motivo or "")

    def test_procura_em_todos_os_links(self):
        motivo = self.sinal(("Ajuda", "https://mal.example/"), ("banco.example", "https://mal.example/"))
        self.assertIn("banco.example", motivo or "")

    def test_mesmo_dominio_ou_subdominio(self):
        self.assertIsNone(self.sinal(("banco.example", "https://www.banco.example/")))
        self.assertIsNone(self.sinal(("www.banco.example", "https://cliques.banco.example/")))

    def test_texto_sem_dominio(self):
        self.assertIsNone(self.sinal(("Clique aqui", "https://mal.example/")))
        self.assertIsNone(self.sinal(("boleto.pdf", "https://mal.example/")))

    def test_sem_link(self):
        self.assertIsNone(self.sinal())


class Avaliar(unittest.TestCase):
    FORTES = {"nome_remetente": "banco.example", "anexos": [Anexo("nota.exe", "application/octet-stream")]}
    FRACOS = {
        "reply_to": ["b@outro.example"],
        "destinatarios": ["ana@destino.example"],
        "links": [
            Link("Ver", "http://192.0.2.7/", "192.0.2.7"),
            Link("Ver", "http://x.example/#ana@destino.example", "x.example"),
        ],
    }

    def conferir(self, campos, veredito, fortes, fracos):
        resultado = avaliar(Email(remetente="x@mal.example", **campos))
        self.assertEqual((resultado[0], len(resultado[1]), len(resultado[2])), (veredito, fortes, fracos))

    def test_dois_fortes(self):
        self.conferir(self.FORTES, PROVAVEL, 2, 0)

    def test_um_forte(self):
        self.conferir({"nome_remetente": "banco.example"}, SUSPEITO, 1, 0)

    def test_um_forte_e_tres_fracos(self):
        self.conferir({"nome_remetente": "banco.example", **self.FRACOS}, SUSPEITO, 1, 3)

    def test_so_fracos(self):
        self.conferir({"reply_to": ["b@outro.example"]}, SUSPEITO, 0, 1)
        self.conferir(self.FRACOS, SUSPEITO, 0, 3)

    def test_nenhum_sinal(self):
        self.conferir({}, SEM_SINAIS, 0, 0)

    def test_devolve_nome_e_motivo(self):
        _, fortes, _ = avaliar(Email(nome_remetente="banco.example", remetente="x@mal.example"))
        nome, motivo = fortes[0]
        self.assertEqual(nome, "Nome de remetente enganoso")
        self.assertIn("banco.example", motivo)

    def test_nenhum_sinal_ficou_de_fora(self):
        usados = [*sinais.SINAIS_FORTES.values(), *sinais.SINAIS_FRACOS.values()]
        existentes = [valor for nome, valor in vars(sinais).items() if nome.startswith("sinal_")]
        self.assertCountEqual(usados, existentes)

    def test_exemplos(self):
        esperados = {
            "legitimo.eml": SEM_SINAIS,
            "falso-banco.eml": PROVAVEL,
            "falsa-cobranca.eml": SUSPEITO,
            "autenticacao-forjada.eml": SEM_SINAIS,
            "newsletter.eml": SUSPEITO,
            # golpes que passam na autenticação e que o programa não reconhece: limitação conhecida
            "dominio-parecido.eml": SEM_SINAIS,
            "falsa-licenca.eml": SEM_SINAIS,
        }
        for nome, veredito in esperados.items():
            with self.subTest(nome):
                self.assertEqual(avaliar(ler_email(exemplo(nome), MX))[0], veredito)


class LinhaDeComando(unittest.TestCase):
    def setUp(self):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        self.pasta = Path(pasta.name)

    def rodar(self, *argumentos):
        """Devolve o código de saída, o que foi para a tela e a mensagem de erro."""
        saida, erro = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(saida), contextlib.redirect_stderr(erro):
            codigo = main([str(argumento) for argumento in argumentos])
        return codigo, saida.getvalue(), erro.getvalue()

    def arquivo(self, dados):
        caminho = self.pasta / "email.eml"
        caminho.write_bytes(dados)
        return caminho

    def test_exemplos(self):
        esperados = {
            "legitimo.eml": (SEM_SINAIS, 0, 0),
            "falso-banco.eml": (PROVAVEL, 2, 0),
            "falsa-cobranca.eml": (SUSPEITO, 1, 1),
            "autenticacao-forjada.eml": (SEM_SINAIS, 0, 0),
            "newsletter.eml": (SUSPEITO, 1, 1),
            # golpes que passam na autenticação e que o programa não reconhece: limitação conhecida
            "dominio-parecido.eml": (SEM_SINAIS, 0, 0),
            "falsa-licenca.eml": (SEM_SINAIS, 0, 0),
        }
        for nome, (veredito, fortes, fracos) in esperados.items():
            with self.subTest(nome):
                codigo, relatorio, erro = self.rodar(EXEMPLOS / nome, "--servidor-confiavel", MX)
                self.assertEqual((codigo, erro), (0, ""))
                self.assertIn(f"**Veredito:** {veredito}\n", relatorio)
                self.assertEqual(relatorio.count("- **Forte:**"), fortes)
                self.assertEqual(relatorio.count("- **Fraco:**"), fracos)
                self.assertEqual("não confirmado" in relatorio, nome == "autenticacao-forjada.eml")
                self.assertEqual("não quer dizer que o e-mail é seguro" in relatorio, veredito == SEM_SINAIS)
                self.assertIn("## O que fazer\n\n1. ", relatorio)

    def test_sem_servidor_confiavel(self):
        codigo, relatorio, _ = self.rodar(EXEMPLOS / "falso-banco.eml")
        self.assertEqual(codigo, 0)
        self.assertIn("não confirmado", relatorio)

    def test_grava_o_relatorio_em_utf8(self):
        entrada = self.arquivo("From: a@x.example\nSubject: Prêmio 🎁\n\n".encode() + b"oi \xff\xfe")
        saida = self.pasta / "relatorio.md"
        codigo, _, _ = self.rodar(entrada, "--saida", saida)
        self.assertEqual(codigo, 0)
        self.assertIn("Prêmio 🎁", saida.read_text(encoding="utf-8"))

    def test_erros_nao_geram_relatorio(self):
        aninhado = b"From: a@x.example\n" + b"".join(
            b'Content-Type: multipart/mixed; boundary="b%d"\n\n--b%d\n' % (i, i) for i in range(3000)
        )
        casos = {
            "nao-existe.eml. Confira o caminho": self.pasta / "nao-existe.eml",
            "não parece ser um e-mail": self.arquivo(b"lista de compras\n"),
        }
        profundo = self.pasta / "profundo.eml"
        profundo.write_bytes(aninhado)
        casos["profundo.eml tem partes ou cabeçalhos malformados"] = profundo
        # cabeçalhos curtos que geram IndexError na biblioteca do Python
        for nome, cabecalho in (("tipo.eml", b"Content-Type: text/html; a*"), ("resposta.eml", b"Reply-To: (x):")):
            malformado = self.pasta / nome
            malformado.write_bytes(b"From: a@x.example\n" + cabecalho + b"\n\noi")
            casos[f"{nome} tem partes ou cabeçalhos malformados"] = malformado
        saida = self.pasta / "relatorio.md"
        for mensagem, entrada in casos.items():
            with self.subTest(mensagem):
                codigo, tela, erro = self.rodar(entrada, "--saida", saida)
                self.assertEqual((codigo, tela), (1, ""))
                self.assertIn(mensagem, erro)
                self.assertFalse(saida.exists())

    def test_nao_grava_por_cima_do_email(self):
        dados = exemplo("legitimo.eml")
        entrada = self.arquivo(dados)
        codigo, _, erro = self.rodar(entrada, "--saida", self.pasta / ".." / self.pasta.name / "email.eml")
        self.assertEqual(codigo, 1)
        self.assertIn("por cima", erro)
        self.assertEqual(entrada.read_bytes(), dados)

    def test_pasta_de_saida_inexistente(self):
        codigo, _, erro = self.rodar(EXEMPLOS / "legitimo.eml", "--saida", self.pasta / "nao" / "existe.md")
        self.assertEqual(codigo, 1)
        self.assertIn("não foi possível gravar", erro)
        self.assertIn("Confira o caminho", erro)

    def test_emoji_na_saida_redirecionada(self):
        # sem ajuste, o Windows usa uma codificação sem emoji quando a saída vai para outro programa
        entrada = self.arquivo("From: a@x.example\nSubject: Prêmio 🎁\n\noi".encode())
        resultado = subprocess.run(
            [sys.executable, EXEMPLOS.parent / "analisador.py", entrada],
            capture_output=True, env={**os.environ, "PYTHONIOENCODING": "cp1252"},
        )
        self.assertEqual(resultado.returncode, 0, resultado.stderr)
        self.assertIn("Prêmio 🎁", resultado.stdout.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
