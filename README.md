# Analisador de Tráfego de Rede

![Analisador de Tráfego de Rede](assets/banner.svg)

<p align="center"><img src="assets/logo.svg" alt="Logotipo Analisador de Tráfego de Rede" width="120"></p>

Estuda registros de tráfego da sua própria rede/laboratório para entender protocolos e comportamentos estranhos — a partir de um arquivo local, sem capturar pacotes.

> **Status:** MVP funcional testado em 2026-12-17 — CLI em Python (só biblioteca padrão), 15 testes automatizados passando, modo `--exemplo` com tráfego fictício e alertas defensivos heurísticos.

## ⚠️ Uso ético e autorizado (leia antes)

Esta é uma ferramenta **educacional e defensiva** de cibersegurança. Analise **somente** registros da **sua própria rede/laboratório** ou de um ambiente em que você tenha **autorização expressa e documentada** para isso. Não intercepte nem analise tráfego de terceiros sem permissão — isso pode violar a privacidade alheia e a legislação aplicável, e não é o objetivo deste projeto.

Por desenho, a ferramenta **não captura pacotes, não usa rede e não precisa de privilégios de administrador**: ela só lê o arquivo local (CSV/JSON) que você indicar. O aviso ético também aparece no `--help`.

## O que ela faz

- Lê registros de tráfego de um arquivo local **CSV ou JSON** com os campos `timestamp, src, dst, porta, protocolo, bytes` (aceita também nomes em português: `data_hora, origem, destino, porta_destino, protocolo, tamanho`).
- Resume: total de registros/bytes, período, IPs únicos, **top origens e destinos por bytes**, **top portas de destino**, **protocolos** e **volume por hora**.
- Detecta padrões defensivos com heurísticas simples e limiares ajustáveis:
  - **possível varredura de portas** — um IP contatando muitas portas distintas (`--limiar-portas`, padrão 10);
  - **possível exfiltração** — muitos bytes de um IP interno para um único IP externo (`--limiar-exfiltracao`, padrão 10.000.000 bytes);
  - **possível beacon** — contatos repetidos (5+) em intervalos muito regulares.
- Cada alerta vem com **recomendação** do que investigar. Alerta é hipótese, não prova de invasão.
- Modo **`--exemplo`**: tráfego 100% fictício embutido (IPs de documentação da RFC 5737), com os três padrões plantados de propósito, para estudar sem nenhum dado real. `--gerar-exemplo arquivo.csv` grava esse tráfego num CSV para você editar e reanalisar.
- Saída em **texto** ou **JSON** (`--formato`), com opção de salvar em arquivo (`--saida`) e controlar o tamanho dos rankings (`--top`).
- Validação de IP, porta, bytes e timestamp, com mensagens de erro claras em português (incluindo o número da linha).

## Instalação

Requer apenas **Python 3.10+** — nenhuma dependência externa, nada para instalar com pip.

```bash
git clone https://github.com/AllisonGrativol/analisador-de-trafego-de-rede.git
cd analisador-de-trafego-de-rede
python3 src/main.py --help
```

## Uso

### 1. Exemplo fictício (sem arquivo, sem rede, para estudar)

```bash
python3 src/main.py --exemplo
```

Saída real:

```text
Análise de tráfego — tráfego fictício de exemplo (nenhum dado real)
Registros: 40 | Volume total: 18.5 MB (18526260 bytes)
Período: 2026-12-17T14:00:00 até 2026-12-17T14:47:30
IPs de origem únicos: 4 | IPs de destino únicos: 5

Top origens por bytes:
  192.168.0.11: 18.2 MB
  192.168.0.10: 312.4 KB
  192.168.0.12: 3.1 KB
  192.168.0.99: 768 B
Top destinos por bytes:
  198.51.100.77: 18.0 MB
  203.0.113.20: 520.5 KB
  198.51.100.99: 3.1 KB
  203.0.113.53: 1.9 KB
  192.168.0.10: 768 B
Top portas de destino (nº de registros):
  443: 17
  53: 7
  8443: 6
  21: 1
  22: 1
Protocolos (nº de registros):
  TCP: 34
  UDP: 6
Volume por hora:
  2026-12-17 14:00: 18.5 MB

⚠️  Alertas defensivos (3):
  [Possível varredura de portas] 192.168.0.99 contatou 12 portas distintas (limiar: 10): 21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3389, 8080
    Recomendação: Verifique qual programa/usuário gerou esse tráfego, confira se o equipamento é conhecido e revise regras de firewall internas.
  [Possível exfiltração de dados] 192.168.0.11 enviou 18.0 MB para o IP externo 198.51.100.77 (limiar: 10.0 MB).
    Recomendação: Confirme se é um envio legítimo (backup, upload conhecido). Se não for, isole o equipamento da rede e investigue antes de apagar qualquer evidência.
  [Possível beacon (contato periódico)] 192.168.0.12 contatou 198.51.100.99:8443 6 vezes, em média a cada 60s, com intervalos muito regulares.
    Recomendação: Identifique o programa responsável: atualizações e monitoramento legítimos também são periódicos, mas malware costuma 'ligar para casa' assim.

Lembrete: alerta é hipótese para investigar, não prova de invasão. Tráfego legítimo também pode disparar.
```

### 2. Gerar o CSV de exemplo e analisar um arquivo seu

```bash
python3 src/main.py --gerar-exemplo exemplo.csv
python3 src/main.py exemplo.csv
```

Formato esperado do seu arquivo (exporte dos registros do seu roteador/firewall/laboratório e ajuste as colunas):

```csv
timestamp,src,dst,porta,protocolo,bytes
2026-12-17T14:00:00,192.168.0.10,203.0.113.20,443,TCP,48000
2026-12-17T14:01:00,192.168.0.10,203.0.113.53,53,UDP,320
```

JSON também é aceito: uma lista de objetos com esses campos (ou um objeto com a chave `registros`).

### 3. Saída em JSON, arquivo e limiares

```bash
python3 src/main.py meu-trafego.csv --formato json --saida relatorio.json
python3 src/main.py meu-trafego.json --top 10 --limiar-portas 20 --limiar-exfiltracao 50000000
```

## Testes

15 testes com `unittest` (biblioteca padrão), **sem rede** — leitura CSV/JSON (inclusive aliases em português), validações, os três alertas, limiares, beacon irregular que não alerta e a CLI de ponta a ponta:

```bash
python3 -m unittest discover -s tests -v
# Ran 15 tests ... OK
```

## Limites honestos

- **Não captura pacotes** nem lê formatos de captura (`.pcap`): trabalha só com registros já exportados em CSV/JSON. Gerar esses registros é tarefa da sua ferramenta de laboratório/roteador, com a sua autorização.
- As heurísticas são **simples e geram falsos positivos e negativos**: backup legítimo parece exfiltração, atualização automática parece beacon, e um ataque lento pode passar despercebido. Serve para aprender e triar, não como IDS de produção.
- A direção do tráfego é a dos registros (origem → destino); sem registros de resposta, "bytes de saída" é o que o arquivo disser.
- IPs "internos" são as faixas privadas/loopback conhecidas (10/8, 172.16/12, 192.168/16, 127/8, IPv6 local); redes com outro desenho podem precisar de ajuste nos limiares.
- Arquivos enormes são lidos inteiros na memória — adequado para estudos e registros de laboratório, não para telemetria massiva.

## Estrutura

```text
.
├── assets/banner.svg
├── docs/architecture.md
├── src/main.py          # CLI completa (biblioteca padrão, sem rede)
├── tests/test_main.py   # 15 testes, sem rede
├── PROMPT-MUSE.md
├── .gitignore
├── LICENSE
└── README.md
```

## Roadmap

- [x] Definir o menor caso de uso funcional (registros locais CSV/JSON)
- [x] Implementar o núcleo com testes (resumo + 3 heurísticas defensivas)
- [x] Adicionar exemplo reproduzível de uso (`--exemplo` / `--gerar-exemplo`)
- [x] Revisar segurança, privacidade e limites (sem captura, sem rede, aviso ético)
- [ ] Importar registros em outros formatos comuns de exportação de roteador/firewall
- [ ] Comparar dois períodos (antes/depois) para ver o que mudou
- [ ] Novas heurísticas defensivas (ex.: muitos destinos distintos de um mesmo IP)

## PROMPT PARA COLOCAR NO MUSE

Copie o texto abaixo e cole no Muse para ele instalar, implementar, testar e deixar esta ferramenta funcionando no seu computador:

```text
Muse, instale e deixe funcionando neste computador a ferramenta Analisador de Tráfego de Rede.

Repositório: https://github.com/AllisonGrativol/analisador-de-trafego-de-rede
O que ela é: Estuda pacotes de rede capturados em laboratório para entender protocolos e comportamentos estranhos.
Topics do projeto: python, cybersecurity, network, packet-analysis, educacao

Faça tudo, nesta ordem, sem pular etapa:

1. ANALISE O REPOSITÓRIO INTEIRO antes de programar: README.md, docs/architecture.md, descrição, topics e estrutura de pastas. Entenda qual é a ferramenta, para quem ela serve e qual é o menor funcionamento real e útil dela. Se algo estiver ambíguo, escolha a opção mais simples e segura e me diga o que escolheu.

2. IMPLEMENTE O CÓDIGO COMPLETO E FUNCIONAL dentro de src/, certinho e organizado: ponto de entrada claro (ex.: src/main.py ou CLI equivalente), código limpo e comentado em português onde ajudar, mensagens de erro claras, sem senha/token/dado pessoal no código, e requirements.txt ou pyproject.toml quando houver dependências (prefira biblioteca padrão e ferramentas gratuitas). Nada de código de mentira, função vazia ou "TODO" no caminho principal.

3. CRIE TESTES em tests/ cobrindo o caminho principal e os erros mais comuns, e RODE os testes até todos passarem. Se um teste falhar, corrija o código, não o teste só para passar.

4. INSTALE A FERRAMENTA NESTE COMPUTADOR: baixe/clone o repositório, instale as dependências, configure o que for preciso e deixe um comando ou atalho pronto para eu usar. Peça minha confirmação antes de instalar algo fora da pasta do projeto ou que peça permissão de administrador, e não apague meus arquivos.

5. DOCUMENTE INSTALAÇÃO E USO passo a passo no README, em português brasileiro simples, com exemplos reais de comando (entrada e saída esperada), para qualquer pessoa saber utilizar a ferramenta certinho sem precisar adivinhar nada. Atualize o README somente com o que foi realmente implementado e testado — nunca apresente como pronto algo que não funciona.

6. ORGANIZE AS IMAGENS: mantenha o banner em assets/banner.svg referenciado no topo do README e, quando fizer sentido, adicione diagrama ou imagem de exemplo em assets/ explicando o fluxo da ferramenta. Deixe a estrutura profissional: README, PROMPT-MUSE.md, docs/architecture.md, LICENSE, .gitignore, src/, tests/ e assets/.

SEGURANÇA E ÉTICA: esta é uma ferramenta educacional/defensiva. Ela só pode ser usada em sistemas próprios, laboratório local ou alvos com autorização expressa e escopo documentado. Não implemente função para invadir, danificar, roubar dados ou burlar proteção de terceiros; inclua esse aviso no README e, quando fizer sentido, uma confirmação de autorização antes de executar.

7. VERIFIQUE EXECUTANDO DE VERDADE: rode a ferramenta com um exemplo real, mostre a saída, rode os testes de novo e só considere pronto quando funcionar. No final, me entregue um resumo curto: o que a ferramenta faz, onde ficou instalada, o comando para usar, o que foi testado e passou, e como desinstalar se eu quiser.

Meta: sair de repositório só organizado para ferramenta nota 10 — funcionando, testada, documentada e bonita.

AUTONOMIA TOTAL (prompt único): este é um super prompt de ponta a ponta — eu mando uma vez só e você faz tudo lá dentro, sem eu precisar mandar vários comandos depois. Não pare no meio, não faça perguntas desnecessárias e decida sozinho todos os detalhes razoáveis (estrutura, nomes de arquivos, biblioteca gratuita, formato de saída). Só pare e me pergunte se houver bloqueio real de permissão/segurança ou uma decisão que só eu posso tomar. Se uma etapa falhar, tente outra forma segura antes de desistir, e continue até a ferramenta estar funcionando e testada.
```

## Licença

MIT. Consulte `LICENSE`.
