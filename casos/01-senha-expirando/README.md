# Caso 1: a senha que expira hoje

## Resumo

O e-mail se passa pelo Microsoft Outlook e tenta convencer a vítima de que a senha dela expira naquele dia, pedindo que ela informe a senha atual. O link leva a um endereço suspeito hospedado em `b-cdn.net`, que não é um domínio oficial da Microsoft, o que indica uma possível página de phishing para roubo de credenciais.

**Veredito: phishing.** Os indicadores de autenticação e o endereço do link apontam para uma tentativa de roubo de credenciais.

## Origem

| Item | Valor |
|---|---|
| Coleção | [Phishing corpus de Jose Nazario](https://monkey.org/~jose/phishing/), arquivo `phishing-2025` |
| Licença | CC BY 4.0 |
| Recebido em | 20/01/2025, 05:40 UTC |
| Message-ID | `<20250119214026.782299E8299A1BA3@empresa>` |
| SHA-256 do `.eml` | `9cfb277cc5d20279b4fe42f4c60bbf66f5fe707ac0113b2e75f43241a663f75f` |

O e-mail original não está neste repositório. O endereço de quem recebeu foi trocado por `vitima@empresa`, inclusive o domínio no Message-ID, e os endereços do golpe estão desarmados.

## Evidências

### O que a vítima vê

O e-mail diz vir de "Microsoft Outlook". Avisa que a senha da conta expira hoje e pede para entrar com a senha atual, para não perder o acesso. O botão se chama `Login With Current Password`.

### O remetente

| Campo | Valor |
|---|---|
| From | `Microsoft Outlook <vitima@empresa>` |
| Para | `vitima@empresa` |
| Return-Path | endereço aleatório em `skyfilles[.]com` |
| Servidor de envio | `mail0.skyfilles[.]com`, IP `45.155.54[.]105` |

O remetente é igual ao destinatário. Isso não torna o e-mail legítimo: o endereço do From pode ser falsificado, e o nome "Microsoft Outlook" não comprova a identidade de quem enviou.

### A autenticação

O servidor confiável é o `imf12.b.hostedemail.com`: foi ele que recebeu o e-mail, segundo o cabeçalho `Received` do topo, e anotou o resultado.

| Verificação | Resultado | O que significa aqui |
|---|---|---|
| SPF | `pass` | `skyfilles[.]com` autoriza o IP que enviou |
| DKIM | `none` | O e-mail não tem assinatura |
| DMARC | `fail` | Nada confirma o domínio que aparece no From |

O SPF autenticou `skyfilles[.]com`, mas esse domínio não está alinhado com o do remetente. Uma assinatura DKIM do domínio da empresa também serviria para o DMARC passar, mas não há nenhuma. A política DMARC do domínio é `none`, que não pede para bloquear as falhas.

### O link

`hxxps://email-microsoffice-serverstystem810fga83[.]b-cdn[.]net#vitima@empresa`

O endereço é longo e usa palavras que imitam serviços da Microsoft, com erros de escrita: `microsoffice`, `serverstystem`. Ele fica em `b-cdn.net`, um serviço legítimo de hospedagem que qualquer pessoa pode usar. O link também carrega o endereço da vítima, o que permite preencher uma página de login falsa.

### O que pesa mais

A falha de DMARC, reforçada pelo link suspeito e pela urgência criada com a expiração da senha.

## O que o programa disse

**Suspeito**, com um sinal forte (DMARC falhou) e um fraco (e-mail da vítima no link).

A análise humana foi além. O programa conta sinais, mas não lê o texto: não percebe a pressa, o pedido da senha atual nem as palavras que imitam a Microsoft no link.

## MITRE ATT&CK

[T1598.003, Phishing for Information: Spearphishing Link](https://attack.mitre.org/techniques/T1598/003/), da tática Reconnaissance. Conferida em 23/12/2026.

A técnica descreve links que levam a vítima a entregar informações, com frequência credenciais, em páginas que imitam um login. A mais conhecida, [T1566.002](https://attack.mitre.org/techniques/T1566/002/), tem foco em links que dão acesso ao sistema da vítima, por exemplo baixando um arquivo malicioso.

## Resposta

**Primeiro:** não clicar no link, preservar o e-mail original com os cabeçalhos, registrar o caso e colocar a mensagem em quarentena.

**Conter:**

- Bloquear a URL ou o endereço completo do link, depois de validar.
- **Não bloquear o remetente do From.** Ele é o endereço da própria vítima, que foi falsificado.
- **Não bloquear todo o `b-cdn.net`.** Sites legítimos também usam esse serviço, então o bloqueio deve atingir só o endereço ligado à ameaça.
- Avaliar o bloqueio de `skyfilles[.]com`, o domínio que realmente enviou o e-mail.

**Investigar:** procurar quem mais recebeu a mensagem e se alguém acessou o link.

**Escalar** se alguém tiver digitado a senha: trocar a senha, encerrar as sessões abertas, revisar o MFA e procurar acessos estranhos à conta.

| Indicador | Tipo |
|---|---|
| `skyfilles[.]com` | Domínio de envio |
| `45.155.54[.]105` | IP de envio em 20/01/2025 |
| `email-microsoffice-serverstystem810fga83[.]b-cdn[.]net` | Domínio do link |

## Limitações

Só com o e-mail, não é possível saber:

- se alguém clicou no link ou informou a senha;
- qual era o conteúdo real da página, que não foi acessada nesta análise;
- quem está por trás do ataque, nem se `skyfilles[.]com` é do atacante ou foi invadido.

Para descobrir isso, seria necessário analisar registros de acesso, logs de autenticação, histórico de navegação e informações dos sistemas de segurança.

As evidências indicam que o From foi falsificado, e não que a conta da vítima foi invadida: o e-mail saiu de um servidor de outro domínio e não passou no DMARC. Mesmo assim, vale conferir os acessos à conta.
