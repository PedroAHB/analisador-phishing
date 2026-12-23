<img src="imagens/capa.png" width="100%" alt="Analisador de E-mails Phishing: personagem sentado em um píer pesca um envelope com sinal de alerta">

# Analisador de phishing

Recebeu um e-mail estranho? Este programa lê o e-mail, aponta sinais de golpe e entrega um relatório com o que fazer em seguida.

- **É seguro de usar:** ele não acessa a internet, não abre links e não abre anexos.
- **É uma ajuda, não uma garantia:** a decisão final é de quem investiga.

**Quer ver uma investigação completa?** Leia o [Caso 1: a senha que expira hoje](casos/01-senha-expirando/README.md), a análise de um golpe real.

## Como rodar no Windows

Você não precisa saber programar. São quatro passos.

**1. Instale o Python.** Baixe em [python.org/downloads](https://www.python.org/downloads/) ou procure por "Python" na Microsoft Store. É gratuito.

**2. Baixe este projeto.** Clique em [baixar o ZIP](https://github.com/PedroAHB/analisador-phishing/archive/refs/heads/main.zip). Depois, clique no arquivo com o botão direito e escolha **Extrair tudo**.

**3. Abra o terminal na pasta do projeto.** Entre na pasta extraída até ver o arquivo `analisador.py`. Clique na barra de endereço da janela, digite `powershell` e aperte Enter.

**4. Rode o programa.** Digite no terminal e aperte Enter:

```
python analisador.py
```

Aparece uma lista com golpes de mentira para você testar. Use as setas do teclado para ir até `falso-banco.eml` e aperte Enter. O resultado é este:

```
falso-banco.eml: Provável phishing

  Forte: DMARC falhou
  Forte: Link disfarçado

Relatório completo em relatorios\falso-banco.txt

Enter para voltar à lista, Esc para sair
```

Testado no Windows, com Python 3.12 e 3.15.

## Como analisar os seus e-mails

**1. Salve o e-mail sem clicar em nada dentro dele.** No Gmail, pelo computador, abra a mensagem, clique nos três pontinhos ao lado de "Responder" e escolha a opção de fazer o download da mensagem. O arquivo termina em `.eml`. Não dê dois cliques nele.

**2. Mova o arquivo para a pasta `emails`**, dentro da pasta do projeto. Pode colocar vários.

**3. Rode `python analisador.py`**, escolha o e-mail com as setas e diga onde você o recebeu.

**4. Leia o resultado na tela.** O relatório completo fica na pasta `relatorios`.

<details>
<summary>Por que o programa pergunta onde recebi o e-mail?</summary>

O servidor que recebe o e-mail anota se o remetente é verdadeiro (os testes SPF, DKIM e DMARC). O golpista pode escrever uma anotação falsa, então o programa só acredita no servidor que você indicar. No Gmail, é o `mx.google.com`.

Em "Outro serviço", o programa funciona, mas esses testes aparecem como "não confirmado" e não contam para o veredito.

</details>

<details>
<summary>Usar sem o menu, direto pelo comando</summary>

Serve para o Linux e o Mac, onde o menu não funciona, e para quem sabe o nome do servidor. Nesses sistemas, ainda não testados, o comando costuma ser `python3`.

```
python analisador.py exemplos/falso-banco.eml --servidor-confiavel mx.destino.example --saida relatorio.txt
```

| Opção | Para que serve |
|---|---|
| `--servidor-confiavel` | Nome que aparece logo depois do primeiro `Authentication-Results:` do e-mail original, quando houver |
| `--saida` | Grava o relatório em um arquivo, em vez de mostrar na tela |

</details>

## O que o resultado quer dizer

| Veredito | O que significa | O que fazer |
|---|---|---|
| **Provável phishing** | Dois ou mais sinais fortes de golpe | Não clique e não responda. Siga o roteiro no fim do relatório |
| **Suspeito** | Um sinal forte, ou só sinais fracos | Confirme com o remetente por outro meio, como o telefone do site oficial |
| **Sem sinais encontrados** | O programa não achou nada | **Não quer dizer que o e-mail é seguro.** Na dúvida, não clique |

### Se algo der errado

| O que apareceu | O que fazer |
|---|---|
| `python` não foi reconhecido ou encontrado | Feche o terminal, abra de novo e tente outra vez. Se continuar, refaça o passo 1 |
| `can't open file` | O terminal está na pasta errada. Abra-o na pasta em que está o `analisador.py` |
| O meu e-mail não está na lista | Confira se ele está na pasta `emails` e se o nome termina em `.eml` |
| `informe o arquivo .eml` | O menu precisa do terminal do Windows. Abra o PowerShell, como no passo 3 |

## Como funciona por dentro

```mermaid
flowchart TD
    A(["Você escolhe o e-mail<br>no menu"]) --> B["<b>1. Lê o e-mail</b><br>remetente, texto, links e anexos"]
    B --> C{"<b>2. O servidor confiável<br>anotou o resultado?</b>"}
    C -->|Sim| D["Usa SPF, DKIM e DMARC"]
    C -->|Não| E["Marca como<br>não confirmado"]
    D --> F["<b>3. Testa os nove sinais</b><br>quatro fortes e cinco fracos"]
    E --> F
    F --> G{"<b>4. Quantos sinais<br>dispararam?</b>"}
    G -->|"Dois ou mais fortes"| H["Provável phishing"]
    G -->|"Um forte ou só fracos"| I["Suspeito"]
    G -->|Nenhum| J["Sem sinais encontrados"]
    H --> K["<b>5. Monta o relatório</b><br>links desarmados e o que fazer"]
    I --> K
    J --> K
    K --> L(["Resultado na tela e<br>relatório em arquivo"])

    classDef perigo fill:#b42318,stroke:#7a1610,color:#ffffff
    classDef atencao fill:#f5b83d,stroke:#9a6b00,color:#1f1f1f
    classDef neutro fill:#d0d5dd,stroke:#667085,color:#1f1f1f
    class H perigo
    class I atencao
    class J neutro
```

1. **Lê o e-mail.** Separa quem enviou, o texto, os links e os anexos. De cada arquivo anexado, calcula o SHA-256, uma espécie de impressão digital.
2. **Confere a autenticação.** SPF, DKIM e DMARC dizem se o e-mail veio mesmo do domínio que aparece no remetente. Só vale a anotação do servidor confiável.
3. **Testa os nove sinais.** Cada sinal que dispara explica o motivo.
4. **Dá o veredito.** Os sinais fortes pesam mais. Os fracos não viram "provável phishing" nem quando são muitos, porque costumam aparecer juntos em e-mails honestos.
5. **Monta o relatório.** Os links saem desarmados (`hxxps://site[.]com`), para ninguém clicar sem querer.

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

## Resultado em e-mails reais

| E-mails | Provável phishing | Suspeito | Sem sinais |
|---|---|---|---|
| 481 golpes de 2025 (Nazario) | 8 | 330 | 143 |
| 15 golpes (Phishing Pot) | 0 | 7 | 8 |
| 10 e-mails legítimos | 0 | 1 | 9 |

- **Três em cada dez golpes do Nazario passaram sem nenhum alerta.** Em 75 desses 143, o DMARC passou: o e-mail saiu mesmo do domínio que aparecia no remetente, próprio do golpista ou não.
- Os números são um teste, não uma estatística: os 481 golpes foram enviados para o mesmo domínio, os 15 foram escolhidos à mão, e dez e-mails legítimos são poucos.

<details>
<summary>Detalhes da medição</summary>

- O sinal que mais disparou foi o e-mail da vítima no link, em 229 dos 481.
- O sinal da empresa da vítima foi criado depois da primeira medição, a partir dos golpes que passavam. Ele reduziu os sem alerta de 161 para 143, mas foi testado nos mesmos e-mails que o inspiraram: em outros, o ganho pode ser menor. Os alarmes falsos dele em e-mails de empresa não foram medidos, porque os dez legítimos foram para uma conta do Gmail.
- O alarme falso foi um e-mail de vaga de emprego, com a resposta direcionada a outra empresa.
- Nos golpes do Nazario, o servidor confiável foi o que escreveu o resultado do topo de cada e-mail. No Phishing Pot, só 2 dos 15 trazem o nome do servidor; nos outros 13, SPF, DKIM e DMARC ficaram como "não confirmado".

</details>

## Limitações

- **Domínio parecido.** O programa não sabe que `banco-seguranca.example` não é do banco. Veja [dominio-parecido.eml](exemplos/dominio-parecido.eml).
- **O texto não é avaliado.** Pressa, ameaça e ofertas boas demais ficam para o analista. Veja [falsa-licenca.eml](exemplos/falsa-licenca.eml).

<details>
<summary>Outros limites conhecidos</summary>

- Subdomínios diferentes, como `a.loja.com` e `b.loja.com`, contam como domínios diferentes.
- Arquivos `.zip` não são abertos, e e-mails anexados não são analisados nem têm o hash calculado.
- O nome da empresa só é reconhecido em uma palavra: `minha-empresa.com` não é ligado a "Minha Empresa".
- Um nome como `Dr.Silva`, sem espaço, pode ser confundido com um domínio.
- O resultado de SPF, DKIM e DMARC é o que o servidor anotou. O programa não consulta o DNS para conferir.
- Se o servidor confiável gravar mais de um cabeçalho de resultado, só o do topo é lido. Os outros aparecem no relatório, mas não contam para o veredito.
- Um parêntese solto, posto pelo golpista no cabeçalho de autenticação, pode fazer o DMARC aparecer como "ausente".
- Um cabeçalho enorme, montado para isso, pode levar vários segundos para ser lido: cerca de 15, com dezenas de milhares de aspas no remetente.

</details>

## Organização

| Arquivo | O que tem |
|---|---|
| [analisador.py](analisador.py) | Leitura do e-mail, relatório e linha de comando |
| [menu.py](menu.py) | Menu com as setas do teclado |
| [sinais.py](sinais.py) | Os nove sinais e a regra do veredito |
| [test_analisador.py](test_analisador.py) e [test_menu.py](test_menu.py) | Testes. Para rodar: `python -m unittest` |
| [emails/](emails) | Onde você coloca os seus e-mails |
| [exemplos/](exemplos) | E-mails fictícios, para testar o programa |
| [casos/](casos) | Investigações de golpes reais |

## Créditos

- [Phishing corpus de Jose Nazario](https://monkey.org/~jose/phishing/), licença CC BY 4.0.
- [Phishing Pot](https://github.com/rf-peixoto/phishing_pot), licença CC BY-NC 4.0.

Os e-mails reais não estão neste repositório.
