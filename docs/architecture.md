# Arquitetura — Analisador de Tráfego de Rede

## Visão geral

CLI educacional e defensiva em Python (somente biblioteca padrão) que analisa registros de tráfego já exportados para um arquivo local CSV/JSON e produz um resumo com alertas heurísticos. Não captura pacotes, não usa rede e não precisa de privilégios: a entrada é sempre um arquivo local da própria rede/laboratório do usuário (ou o tráfego fictício embutido).

## Componentes implementados

Tudo em `src/main.py`, em camadas testáveis separadamente:

- **Leitura e validação** (`carregar_arquivo`, `carregar_csv`, `carregar_json`, `_validar_registro`): aceita CSV e JSON (lista ou objeto com `registros`), nomes de coluna em inglês ou português (`ALIASES`), e valida timestamp (ISO 8601), IPs (`ipaddress`), porta (0–65535), bytes (inteiro ≥ 0) e protocolo. Erros citam a linha/item e o motivo, em português.
- **Exemplo fictício** (`gerar_registros_exemplo`, `registros_para_csv`): tráfego determinístico com IPs de documentação (RFC 5737) e três padrões plantados (varredura, exfiltração, beacon); `--gerar-exemplo` grava o CSV equivalente.
- **Análise** (`analisar`): totais, período, IPs únicos, rankings (origens/destinos por bytes, portas, protocolos) e volume por hora, usando `Counter`.
- **Heurísticas defensivas** (`detectar_alertas`): portas distintas por origem ≥ limiar; bytes interno→externo por par ≥ limiar (redes internas = faixas privadas/loopback conhecidas); beacon = 5+ contatos ao mesmo destino:porta com desvio-padrão/média dos intervalos < 0,2. Cada alerta tem tipo, detalhe e recomendação.
- **Saída** (`formatar_texto`, JSON via `json.dumps`): relatório em texto ou JSON, opcionalmente salvo com `--saida`.
- **CLI** (`criar_parser`, `main`): `--help` em português com aviso ético; exige arquivo **ou** `--exemplo`; valida limiares; códigos de saída 0 (ok) e 2 (erro de uso/entrada).

## Testes

`tests/test_main.py` (15 testes, `unittest`, sem rede): leitura CSV/JSON e aliases, erros de validação, resumo/volume por hora, os três alertas no exemplo, limiares que desligam alertas, beacon irregular sem alerta, classificação de IP interno e CLI de ponta a ponta (exemplo, JSON + `--saida`, gerar exemplo e reanalisar, erros, `--help`).

## Princípios

- Menor fluxo completo primeiro; biblioteca padrão apenas.
- Nenhuma coleta: só lê o arquivo indicado; nada é enviado para lugar nenhum.
- Falhar de forma segura e explicar o limite (erro claro, código 2).
- Alerta é hipótese para investigar, nunca veredito — a recomendação acompanha cada alerta.
- Exemplos reproduzíveis e testes junto do código.
