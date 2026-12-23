<img src="imagens/capa.png" width="100%" alt="Analisador de E-mails Phishing: personagem sentado em um píer pesca um envelope com sinal de alerta">

# Analisador de phishing

Programa em Python que lê um e-mail suspeito (`.eml`), aponta sinais de phishing e gera um relatório com o que fazer em seguida. Ele ajuda na triagem, e a decisão final é de quem investiga.

Ele nunca acessa a internet, não abre links e não grava anexos.

**Comece por aqui:** [Caso 1: a senha que expira hoje](casos/01-senha-expirando/README.md), a investigação de um golpe real, das evidências à resposta.

## O que ele faz

- Lê o resultado de SPF, DKIM e DMARC, mas só acredita no servidor que você indicar como confiável. O próprio golpista pode escrever esse cabeçalho.
- Extrai texto, links e anexos, com o SHA-256 de cada arquivo anexado.
- Testa nove sinais de phishing e explica o motivo de cada um que disparou.
- Dá um veredito e um roteiro de resposta.
- Desarma os links (`hxxps://site[.]com`) e isola o conteúdo do e-mail, para nada no relatório virar link ou imagem.

## Como usar

Só precisa do Python, sem instalar bibliotecas. Testado no Python 3.15, no Windows.

```
python analisador.py exemplos/falso-banco.eml --servidor-confiavel mx.destino.example
```

| Opção | Para que serve |
|---|---|
| `--servidor-confiavel` | Servidor que recebeu o e-mail, como `mx.google.com` no Gmail. Sem ele, SPF, DKIM e DMARC aparecem como "não confirmado" e não contam para o veredito |
| `--saida` | Grava o relatório em um arquivo, em vez de mostrar na tela |

Início do relatório gerado por esse comando:

```
# Relatório de análise

**Veredito:** Provável phishing

- **Forte:** DMARC falhou. `DMARC falhou: a mensagem não passou na validação de autenticação e alinhamento do domínio`
- **Forte:** Link disfarçado. `O link mostra o domínio banco.example, mas leva para banco.example.mal.example`
```

Para rodar os testes:

```
python -m unittest
```

## Os sinais

| Sinal | Peso | Quando pode ser inocente |
|---|---|---|
| DMARC falhou | Forte | Lista de discussão ou encaminhamento |
| O texto do link mostra um domínio, e o destino é outro | Forte | Newsletter que mede cliques |
| Anexo perigoso: programa, script, atalho, imagem de disco, página HTML, Office com macro ou extensão dupla | Forte | Sistema interno que envia relatórios em HTML |
| O nome do remetente mostra um domínio que não é o dele | Forte | Serviço que envia em nome de outra empresa |
| A resposta (Reply-To) vai para outro domínio | Fraco | Newsletter ou site de vagas |
| SPF ou DKIM falhou, sem falha de DMARC | Fraco | Encaminhamento |
| Link com IP ou com letras que imitam outras | Fraco | Equipamento interno ou domínio com acento |
| O link leva o e-mail da vítima | Fraco | Link para cancelar a inscrição |
| O nome do remetente cita a empresa da vítima, mas o e-mail vem de fora | Fraco | Serviço que escreve "Fulano via Empresa" |

| Veredito | Regra |
|---|---|
| Provável phishing | Dois ou mais sinais fortes |
| Suspeito | Um sinal forte, ou só sinais fracos |
| Sem sinais encontrados | Nenhum sinal. Não quer dizer que o e-mail é seguro |

Sinais fracos não se somam até virar "provável phishing", porque costumam aparecer juntos em e-mails honestos.

## Resultado em e-mails reais

| E-mails | Provável phishing | Suspeito | Sem sinais |
|---|---|---|---|
| 481 golpes de 2025 (Nazario) | 8 | 330 | 143 |
| 15 golpes (Phishing Pot) | 0 | 7 | 8 |
| 10 e-mails legítimos | 0 | 1 | 9 |

- **Três em cada dez golpes do Nazario passaram sem nenhum alerta.** Em 75 desses 143, o DMARC passou: o e-mail saiu mesmo do domínio que aparecia no remetente, próprio do golpista ou não.
- O sinal que mais disparou foi o e-mail da vítima no link, em 229 dos 481.
- O sinal da empresa da vítima foi criado depois da primeira medição, a partir dos golpes que passavam. Ele reduziu os sem alerta de 161 para 143, mas foi testado nos mesmos e-mails que o inspiraram: em outros, o ganho pode ser menor. Os alarmes falsos dele em e-mails de empresa não foram medidos, porque os dez legítimos foram para uma conta do Gmail.
- O alarme falso foi um e-mail de vaga de emprego, com a resposta direcionada a outra empresa.
- Os números são um teste, não uma estatística: os 481 golpes foram enviados para o mesmo domínio, os 15 foram escolhidos à mão, e dez e-mails legítimos são poucos.
- Nos golpes do Nazario, o servidor confiável foi o que escreveu o resultado do topo de cada e-mail. No Phishing Pot, só 2 dos 15 trazem o nome do servidor; nos outros 13, SPF, DKIM e DMARC ficaram como "não confirmado".

## Limitações

- **Domínio parecido.** O programa não sabe que `banco-seguranca.example` não é do banco. Veja [dominio-parecido.eml](exemplos/dominio-parecido.eml).
- **O texto não é avaliado.** Pressa, ameaça e ofertas boas demais ficam para o analista. Veja [falsa-licenca.eml](exemplos/falsa-licenca.eml).
- Subdomínios diferentes, como `a.loja.com` e `b.loja.com`, contam como domínios diferentes.
- Arquivos `.zip` não são abertos, e e-mails anexados não são analisados nem têm o hash calculado.
- O nome da empresa só é reconhecido em uma palavra: `minha-empresa.com` não é ligado a "Minha Empresa".
- Um nome como `Dr.Silva`, sem espaço, pode ser confundido com um domínio.
- O resultado de SPF, DKIM e DMARC é o que o servidor anotou. O programa não consulta o DNS para conferir.
- Se o servidor confiável gravar mais de um cabeçalho de resultado, só o do topo é lido. Os outros aparecem no relatório, mas não contam para o veredito.
- Um parêntese solto, posto pelo golpista no cabeçalho de autenticação, pode fazer o DMARC aparecer como "ausente".
- Um cabeçalho enorme, montado para isso, pode levar vários segundos para ser lido: cerca de 15, com dezenas de milhares de aspas no remetente.

## Organização

| Arquivo | O que tem |
|---|---|
| [analisador.py](analisador.py) | Leitura do e-mail, relatório e linha de comando |
| [sinais.py](sinais.py) | Os nove sinais e a regra do veredito |
| [test_analisador.py](test_analisador.py) | Testes |
| [exemplos/](exemplos) | E-mails fictícios usados nos testes |
| [casos/](casos) | Investigações de golpes reais |

## Créditos

- [Phishing corpus de Jose Nazario](https://monkey.org/~jose/phishing/), licença CC BY 4.0.
- [Phishing Pot](https://github.com/rf-peixoto/phishing_pot), licença CC BY-NC 4.0.

Os e-mails reais não estão neste repositório.
