import hashlib
import unittest
from pathlib import Path

from analisador import ler_autenticacao, ler_email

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


if __name__ == "__main__":
    unittest.main()
