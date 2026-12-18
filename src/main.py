#!/usr/bin/env python3
"""Analisador de Tráfego de Rede — ferramenta educacional e defensiva.

Analisa registros de tráfego já coletados e salvos em arquivo local
(CSV ou JSON): resume principais IPs, portas e protocolos, volume por
hora e aponta padrões que merecem investigação defensiva (possível
varredura de portas, possível exfiltração e beacons periódicos).

Importante: esta ferramenta NÃO captura pacotes, NÃO usa rede e NÃO
precisa de privilégios de administrador. Ela só lê o arquivo que você
indicar — que deve vir da sua própria rede/laboratório ou de um ambiente
em que você tenha autorização expressa para analisar os registros.

Somente biblioteca padrão do Python 3.10+. Nenhuma dependência externa.
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

AVISO_ETICO = (
    "USO ÉTICO: ferramenta educacional e defensiva. Analise SOMENTE "
    "registros da sua própria rede/laboratório ou de ambiente com "
    "autorização expressa e documentada. Não intercepte nem analise "
    "tráfego de terceiros sem permissão."
)

# Nomes de coluna aceitos (português e inglês) -> nome interno.
ALIASES = {
    "timestamp": "timestamp", "data_hora": "timestamp", "data": "timestamp",
    "hora": "timestamp", "tempo": "timestamp",
    "src": "src", "origem": "src", "ip_origem": "src", "source": "src",
    "dst": "dst", "destino": "dst", "ip_destino": "dst",
    "destination": "dst",
    "porta": "porta", "porta_destino": "porta", "port": "porta",
    "dport": "porta",
    "protocolo": "protocolo", "protocol": "protocolo", "proto": "protocolo",
    "bytes": "bytes", "tamanho": "bytes", "volume": "bytes",
}
CAMPOS_OBRIGATORIOS = ["timestamp", "src", "dst", "porta", "protocolo", "bytes"]

LIMIAR_PORTAS_PADRAO = 10
LIMIAR_EXFILTRACAO_PADRAO = 10_000_000  # 10 MB de um IP interno p/ um externo


# --------------------------------------------------------------------------
# Leitura e validação dos registros
# --------------------------------------------------------------------------

def _parse_timestamp(valor: object, onde: str) -> datetime:
    texto = str(valor).strip()
    # Aceita ISO 8601 (com ou sem 'Z') e "AAAA-MM-DD HH:MM:SS".
    try:
        return datetime.fromisoformat(texto.replace("Z", "+00:00")).replace(
            tzinfo=None)
    except ValueError:
        raise ValueError(
            f"{onde}: timestamp inválido: {valor!r}. "
            "Use o formato 2026-12-17T14:30:00."
        ) from None


def _validar_registro(bruto: dict, onde: str) -> dict:
    """Normaliza um registro bruto ou levanta ValueError com o motivo."""
    registro: dict = {}
    for chave, valor in bruto.items():
        interno = ALIASES.get(str(chave).strip().lower())
        if interno:
            registro[interno] = valor
    faltando = [c for c in CAMPOS_OBRIGATORIOS if c not in registro
                or str(registro[c]).strip() == ""]
    if faltando:
        raise ValueError(
            f"{onde}: campos obrigatórios faltando: {', '.join(faltando)}. "
            f"Esperado: {', '.join(CAMPOS_OBRIGATORIOS)}.")
    registro["timestamp"] = _parse_timestamp(registro["timestamp"], onde)
    for campo in ("src", "dst"):
        ip = str(registro[campo]).strip()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError(
                f"{onde}: IP inválido em '{campo}': {ip!r}.") from None
        registro[campo] = ip
    try:
        porta = int(registro["porta"])
    except (TypeError, ValueError):
        raise ValueError(
            f"{onde}: porta inválida: {registro['porta']!r} "
            "(esperado um número de 0 a 65535).") from None
    if not 0 <= porta <= 65535:
        raise ValueError(f"{onde}: porta fora do intervalo 0-65535: {porta}.")
    registro["porta"] = porta
    try:
        total_bytes = int(registro["bytes"])
    except (TypeError, ValueError):
        raise ValueError(
            f"{onde}: bytes inválido: {registro['bytes']!r} "
            "(esperado um número inteiro >= 0).") from None
    if total_bytes < 0:
        raise ValueError(f"{onde}: bytes não pode ser negativo: {total_bytes}.")
    registro["bytes"] = total_bytes
    registro["protocolo"] = str(registro["protocolo"]).strip().upper()
    if not registro["protocolo"]:
        raise ValueError(f"{onde}: protocolo vazio.")
    return registro


def carregar_csv(texto: str) -> list[dict]:
    leitor = csv.DictReader(io.StringIO(texto))
    if not leitor.fieldnames:
        raise ValueError("arquivo CSV vazio ou sem cabeçalho.")
    registros = [
        _validar_registro(linha, f"linha {numero}")
        for numero, linha in enumerate(leitor, start=2)
        if any(str(v).strip() for v in linha.values() if v is not None)
    ]
    if not registros:
        raise ValueError("nenhum registro de tráfego encontrado no arquivo.")
    return registros


def carregar_json(texto: str) -> list[dict]:
    try:
        dados = json.loads(texto)
    except json.JSONDecodeError as erro:
        raise ValueError(f"JSON inválido: {erro}.") from None
    if isinstance(dados, dict):  # aceita {"registros": [...]}
        dados = dados.get("registros", dados.get("records"))
    if not isinstance(dados, list) or not dados:
        raise ValueError(
            "JSON esperado: uma lista de registros (ou um objeto com a "
            "chave 'registros'), com pelo menos um item.")
    registros = []
    for indice, item in enumerate(dados, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"item {indice}: esperado um objeto JSON.")
        registros.append(_validar_registro(item, f"item {indice}"))
    return registros


def carregar_arquivo(caminho: str | Path) -> list[dict]:
    """Lê um arquivo .csv ou .json local com registros de tráfego."""
    caminho = Path(caminho)
    texto = caminho.read_text(encoding="utf-8-sig")  # OSError sobe p/ a CLI
    sufixo = caminho.suffix.lower()
    if sufixo == ".csv":
        return carregar_csv(texto)
    if sufixo == ".json":
        return carregar_json(texto)
    raise ValueError(
        f"formato não suportado: {caminho.name!r}. Use um arquivo .csv ou .json.")


# --------------------------------------------------------------------------
# Tráfego fictício de exemplo (para estudar sem nenhum dado real)
# --------------------------------------------------------------------------

def gerar_registros_exemplo() -> list[dict]:
    """Tráfego 100% fictício com padrões defensivos plantados de propósito.

    IPs externos usam as faixas de documentação (RFC 5737), que nunca são
    endereços reais: 203.0.113.0/24 e 198.51.100.0/24.
    """
    base = datetime(2026, 12, 17, 14, 0, 0)
    brutos: list[dict] = []

    def add(minutos, src, dst, porta, protocolo, total_bytes, segundos=0):
        brutos.append({
            "timestamp": (base + timedelta(minutes=minutos,
                                           seconds=segundos)).isoformat(),
            "src": src, "dst": dst, "porta": porta,
            "protocolo": protocolo, "bytes": total_bytes,
        })

    # Uso normal: navegação e DNS de dois computadores da rede local,
    # em intervalos irregulares (como tráfego humano de verdade).
    for i, minuto in enumerate([0, 3, 11, 14, 29, 47]):
        add(minuto, "192.168.0.10", "203.0.113.20", 443, "TCP",
            48_000 + i * 1_500)
        add(minuto, "192.168.0.10", "203.0.113.53", 53, "UDP", 320,
            segundos=30)
    for minuto in [2, 9, 15, 26, 38, 44]:
        add(minuto, "192.168.0.11", "203.0.113.20", 443, "TCP", 35_000)
    # Padrão 1 (plantado): um IP tocando muitas portas distintas = varredura?
    for i, porta in enumerate([21, 22, 23, 25, 53, 80, 110, 139, 443, 445,
                               3389, 8080]):
        add(20, "192.168.0.99", "192.168.0.10", porta, "TCP", 64, segundos=i * 2)
    # Padrão 2 (plantado): muitos bytes saindo p/ um IP externo = exfiltração?
    for i in range(4):
        add(30 + i * 3, "192.168.0.11", "198.51.100.77", 443, "TCP", 4_500_000)
    # Padrão 3 (plantado): contatos regulares a cada 60s = beacon?
    for i in range(6):
        add(5 + i, "192.168.0.12", "198.51.100.99", 8443, "TCP", 512)
    return [_validar_registro(r, f"exemplo {i}")
            for i, r in enumerate(brutos, start=1)]


def registros_para_csv(registros: list[dict]) -> str:
    saida = io.StringIO()
    escritor = csv.writer(saida)
    escritor.writerow(CAMPOS_OBRIGATORIOS)
    for r in sorted(registros, key=lambda x: x["timestamp"]):
        escritor.writerow([r["timestamp"].isoformat(), r["src"], r["dst"],
                           r["porta"], r["protocolo"], r["bytes"]])
    return saida.getvalue()


# --------------------------------------------------------------------------
# Análise defensiva
# --------------------------------------------------------------------------

_REDES_INTERNAS = [ipaddress.ip_network(rede) for rede in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "::1/128", "fc00::/7", "fe80::/10",
)]


def ip_interno(ip: str) -> bool:
    endereco = ipaddress.ip_address(ip)
    return any(endereco in rede for rede in _REDES_INTERNAS
               if endereco.version == rede.version)


def _top(contador: Counter, limite: int) -> list[dict]:
    return [{"valor": valor, "total": total}
            for valor, total in contador.most_common(limite)]


def detectar_alertas(registros: list[dict], limiar_portas: int,
                     limiar_exfiltracao: int) -> list[dict]:
    """Heurísticas defensivas simples. Alerta != certeza: investigue."""
    alertas: list[dict] = []

    # 1) Muitas portas distintas a partir de um mesmo IP de origem.
    portas_por_src: dict[str, set[int]] = defaultdict(set)
    for r in registros:
        portas_por_src[r["src"]].add(r["porta"])
    for src, portas in sorted(portas_por_src.items()):
        if len(portas) >= limiar_portas:
            alertas.append({
                "tipo": "possivel_varredura",
                "titulo": "Possível varredura de portas",
                "detalhe": (f"{src} contatou {len(portas)} portas distintas "
                            f"(limiar: {limiar_portas}): "
                            + ", ".join(str(p) for p in sorted(portas))),
                "recomendacao": ("Verifique qual programa/usuário gerou esse "
                                 "tráfego, confira se o equipamento é "
                                 "conhecido e revise regras de firewall "
                                 "internas."),
            })

    # 2) Muitos bytes de um IP interno para um único IP externo.
    saida_por_par: Counter = Counter()
    for r in registros:
        if ip_interno(r["src"]) and not ip_interno(r["dst"]):
            saida_por_par[(r["src"], r["dst"])] += r["bytes"]
    for (src, dst), total in sorted(saida_por_par.items()):
        if total >= limiar_exfiltracao:
            alertas.append({
                "tipo": "possivel_exfiltracao",
                "titulo": "Possível exfiltração de dados",
                "detalhe": (f"{src} enviou {formatar_bytes(total)} para o IP "
                            f"externo {dst} (limiar: "
                            f"{formatar_bytes(limiar_exfiltracao)})."),
                "recomendacao": ("Confirme se é um envio legítimo (backup, "
                                 "upload conhecido). Se não for, isole o "
                                 "equipamento da rede e investigue antes de "
                                 "apagar qualquer evidência."),
            })

    # 3) Beacon: contatos repetidos em intervalos muito regulares.
    contatos: dict[tuple, list[datetime]] = defaultdict(list)
    for r in registros:
        contatos[(r["src"], r["dst"], r["porta"])].append(r["timestamp"])
    for (src, dst, porta), tempos in sorted(contatos.items()):
        if len(tempos) < 5:
            continue
        tempos.sort()
        intervalos = [(b - a).total_seconds()
                      for a, b in zip(tempos, tempos[1:])]
        media = statistics.mean(intervalos)
        if media <= 0:
            continue
        # Desvio pequeno em relação à média = ritmo de "relógio".
        if statistics.pstdev(intervalos) / media < 0.2:
            alertas.append({
                "tipo": "possivel_beacon",
                "titulo": "Possível beacon (contato periódico)",
                "detalhe": (f"{src} contatou {dst}:{porta} {len(tempos)} "
                            f"vezes, em média a cada {media:.0f}s, com "
                            "intervalos muito regulares."),
                "recomendacao": ("Identifique o programa responsável: "
                                 "atualizações e monitoramento legítimos "
                                 "também são periódicos, mas malware "
                                 "costuma 'ligar para casa' assim."),
            })
    return alertas


def analisar(registros: list[dict], top: int = 5,
             limiar_portas: int = LIMIAR_PORTAS_PADRAO,
             limiar_exfiltracao: int = LIMIAR_EXFILTRACAO_PADRAO) -> dict:
    """Resumo completo do tráfego + alertas defensivos."""
    bytes_origem: Counter = Counter()
    bytes_destino: Counter = Counter()
    portas: Counter = Counter()
    protocolos: Counter = Counter()
    por_hora: Counter = Counter()
    for r in registros:
        bytes_origem[r["src"]] += r["bytes"]
        bytes_destino[r["dst"]] += r["bytes"]
        portas[r["porta"]] += 1
        protocolos[r["protocolo"]] += 1
        por_hora[r["timestamp"].strftime("%Y-%m-%d %H:00")] += r["bytes"]
    tempos = [r["timestamp"] for r in registros]
    return {
        "total_registros": len(registros),
        "total_bytes": sum(r["bytes"] for r in registros),
        "periodo": {"inicio": min(tempos).isoformat(),
                    "fim": max(tempos).isoformat()},
        "ips_origem_unicos": len(bytes_origem),
        "ips_destino_unicos": len(bytes_destino),
        "top_origens_por_bytes": _top(bytes_origem, top),
        "top_destinos_por_bytes": _top(bytes_destino, top),
        "top_portas_destino": _top(portas, top),
        "protocolos": _top(protocolos, top),
        "volume_por_hora": [{"hora": hora, "bytes": por_hora[hora]}
                            for hora in sorted(por_hora)],
        "alertas": detectar_alertas(registros, limiar_portas,
                                    limiar_exfiltracao),
    }


def formatar_bytes(total: int) -> str:
    valor = float(total)
    for unidade in ("B", "KB", "MB", "GB", "TB"):
        if valor < 1000 or unidade == "TB":
            return (f"{valor:.0f} {unidade}" if unidade == "B"
                    else f"{valor:.1f} {unidade}")
        valor /= 1000
    return f"{valor:.1f} TB"  # inalcançável, só para o verificador de tipos


def formatar_texto(relatorio: dict, origem: str) -> str:
    linhas = [
        f"Análise de tráfego — {origem}",
        f"Registros: {relatorio['total_registros']} | "
        f"Volume total: {formatar_bytes(relatorio['total_bytes'])} "
        f"({relatorio['total_bytes']} bytes)",
        f"Período: {relatorio['periodo']['inicio']} até "
        f"{relatorio['periodo']['fim']}",
        f"IPs de origem únicos: {relatorio['ips_origem_unicos']} | "
        f"IPs de destino únicos: {relatorio['ips_destino_unicos']}",
        "",
        "Top origens por bytes:",
    ]
    linhas += [f"  {i['valor']}: {formatar_bytes(i['total'])}"
               for i in relatorio["top_origens_por_bytes"]]
    linhas.append("Top destinos por bytes:")
    linhas += [f"  {i['valor']}: {formatar_bytes(i['total'])}"
               for i in relatorio["top_destinos_por_bytes"]]
    linhas.append("Top portas de destino (nº de registros):")
    linhas += [f"  {i['valor']}: {i['total']}"
               for i in relatorio["top_portas_destino"]]
    linhas.append("Protocolos (nº de registros):")
    linhas += [f"  {i['valor']}: {i['total']}"
               for i in relatorio["protocolos"]]
    linhas.append("Volume por hora:")
    linhas += [f"  {i['hora']}: {formatar_bytes(i['bytes'])}"
               for i in relatorio["volume_por_hora"]]
    linhas.append("")
    if relatorio["alertas"]:
        linhas.append(f"⚠️  Alertas defensivos ({len(relatorio['alertas'])}):")
        for alerta in relatorio["alertas"]:
            linhas.append(f"  [{alerta['titulo']}] {alerta['detalhe']}")
            linhas.append(f"    Recomendação: {alerta['recomendacao']}")
    else:
        linhas.append("Nenhum alerta defensivo: nenhum padrão suspeito "
                      "passou dos limiares configurados.")
    linhas.append("")
    linhas.append("Lembrete: alerta é hipótese para investigar, não prova "
                  "de invasão. Tráfego legítimo também pode disparar.")
    return "\n".join(linhas)


# --------------------------------------------------------------------------
# Interface de linha de comando
# --------------------------------------------------------------------------

def criar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="analisador-de-trafego-de-rede",
        description=(
            "Analisa registros de tráfego de um arquivo local CSV/JSON "
            "(timestamp, src, dst, porta, protocolo, bytes): principais "
            "IPs/portas/protocolos, volume por hora e alertas defensivos. "
            "Não captura pacotes, não usa rede e não precisa de "
            "administrador."),
        epilog=AVISO_ETICO + " Para estudar sem dados reais, use --exemplo.",
    )
    parser.add_argument(
        "arquivo", nargs="?", metavar="ARQUIVO",
        help="arquivo .csv ou .json local com os registros de tráfego")
    parser.add_argument(
        "--exemplo", action="store_true",
        help="analisa um tráfego fictício embutido (sem arquivo, sem rede)")
    parser.add_argument(
        "--gerar-exemplo", metavar="ARQUIVO.csv",
        help="grava o tráfego fictício de exemplo neste arquivo CSV e sai")
    parser.add_argument(
        "--formato", choices=["texto", "json"], default="texto",
        help="formato da saída (padrão: texto)")
    parser.add_argument(
        "--saida", metavar="ARQUIVO",
        help="salva o relatório neste arquivo, além de imprimir")
    parser.add_argument(
        "--top", type=int, default=5, metavar="N",
        help="quantos itens mostrar nos rankings (padrão: 5)")
    parser.add_argument(
        "--limiar-portas", type=int, default=LIMIAR_PORTAS_PADRAO,
        metavar="N",
        help="portas distintas de um mesmo IP para alertar possível "
             f"varredura (padrão: {LIMIAR_PORTAS_PADRAO})")
    parser.add_argument(
        "--limiar-exfiltracao", type=int,
        default=LIMIAR_EXFILTRACAO_PADRAO, metavar="BYTES",
        help="bytes de um IP interno para um externo para alertar "
             f"possível exfiltração (padrão: {LIMIAR_EXFILTRACAO_PADRAO})")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = criar_parser().parse_args(argv)

    if args.top < 1 or args.limiar_portas < 2 or args.limiar_exfiltracao < 1:
        print("Erro: --top deve ser >= 1, --limiar-portas >= 2 e "
              "--limiar-exfiltracao >= 1.", file=sys.stderr)
        return 2

    # Gerar o CSV de exemplo é uma operação isolada.
    if args.gerar_exemplo:
        if args.arquivo or args.exemplo:
            print("Erro: use --gerar-exemplo sozinho, sem arquivo nem "
                  "--exemplo.", file=sys.stderr)
            return 2
        try:
            Path(args.gerar_exemplo).write_text(
                registros_para_csv(gerar_registros_exemplo()),
                encoding="utf-8")
        except OSError as erro:
            print(f"Erro ao gravar o exemplo: {erro}", file=sys.stderr)
            return 2
        print(f"Exemplo fictício gravado em {args.gerar_exemplo}. "
              f"Analise com: python3 src/main.py {args.gerar_exemplo}")
        return 0

    if bool(args.arquivo) == bool(args.exemplo):
        print("Erro: informe um arquivo .csv/.json OU use --exemplo "
              "(um dos dois).\n" + AVISO_ETICO, file=sys.stderr)
        return 2

    try:
        if args.exemplo:
            registros = gerar_registros_exemplo()
            origem = "tráfego fictício de exemplo (nenhum dado real)"
        else:
            registros = carregar_arquivo(args.arquivo)
            origem = f"arquivo local {args.arquivo}"
    except FileNotFoundError:
        print(f"Erro: arquivo não encontrado: {args.arquivo}",
              file=sys.stderr)
        return 2
    except (ValueError, OSError) as erro:
        print(f"Erro: {erro}", file=sys.stderr)
        return 2

    relatorio = analisar(registros, top=args.top,
                         limiar_portas=args.limiar_portas,
                         limiar_exfiltracao=args.limiar_exfiltracao)
    if args.formato == "json":
        texto = json.dumps({"origem": origem, **relatorio},
                           ensure_ascii=False, indent=2)
    else:
        texto = formatar_texto(relatorio, origem)
    print(texto)
    if args.saida:
        try:
            Path(args.saida).write_text(texto + "\n", encoding="utf-8")
        except OSError as erro:
            print(f"Erro ao salvar o relatório: {erro}", file=sys.stderr)
            return 2
        print(f"Relatório salvo em {args.saida}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
