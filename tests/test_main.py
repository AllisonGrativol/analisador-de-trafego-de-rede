"""Testes do Analisador de Tráfego de Rede — sem rede, só arquivos locais."""

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

CAMINHO = Path(__file__).resolve().parents[1] / "src" / "main.py"
spec = importlib.util.spec_from_file_location("trafego_main", CAMINHO)
main_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main_mod)

CSV_SIMPLES = (
    "timestamp,src,dst,porta,protocolo,bytes\n"
    "2026-12-17T14:00:00,192.168.0.10,203.0.113.20,443,TCP,1000\n"
    "2026-12-17T14:05:00,192.168.0.10,203.0.113.53,53,UDP,200\n"
    "2026-12-17T15:00:00,192.168.0.11,203.0.113.20,443,TCP,3000\n"
)


def rodar(argv):
    saida, erros = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(saida), contextlib.redirect_stderr(erros):
        codigo = main_mod.main(argv)
    return codigo, saida.getvalue(), erros.getvalue()


class TestLeitura(unittest.TestCase):
    def test_csv_valido(self):
        registros = main_mod.carregar_csv(CSV_SIMPLES)
        self.assertEqual(len(registros), 3)
        self.assertEqual(registros[0]["porta"], 443)
        self.assertEqual(registros[0]["protocolo"], "TCP")

    def test_csv_com_aliases_em_portugues(self):
        texto = ("data_hora,origem,destino,porta_destino,protocolo,tamanho\n"
                 "2026-12-17 14:00:00,10.0.0.2,10.0.0.1,22,tcp,500\n")
        registros = main_mod.carregar_csv(texto)
        self.assertEqual(registros[0]["src"], "10.0.0.2")
        self.assertEqual(registros[0]["bytes"], 500)
        self.assertEqual(registros[0]["protocolo"], "TCP")

    def test_json_lista_e_objeto(self):
        item = {"timestamp": "2026-12-17T14:00:00Z", "src": "10.0.0.2",
                "dst": "203.0.113.1", "porta": 80, "protocolo": "TCP",
                "bytes": 123}
        self.assertEqual(len(main_mod.carregar_json(json.dumps([item]))), 1)
        self.assertEqual(
            len(main_mod.carregar_json(json.dumps({"registros": [item]}))), 1)

    def test_erros_de_validacao(self):
        casos = [
            # campo faltando
            "timestamp,src,dst,porta,protocolo\n"
            "2026-12-17T14:00:00,10.0.0.2,10.0.0.1,80,TCP\n",
            # IP inválido
            "timestamp,src,dst,porta,protocolo,bytes\n"
            "2026-12-17T14:00:00,999.0.0.1,10.0.0.1,80,TCP,10\n",
            # porta fora do intervalo
            "timestamp,src,dst,porta,protocolo,bytes\n"
            "2026-12-17T14:00:00,10.0.0.2,10.0.0.1,70000,TCP,10\n",
            # bytes negativo
            "timestamp,src,dst,porta,protocolo,bytes\n"
            "2026-12-17T14:00:00,10.0.0.2,10.0.0.1,80,TCP,-5\n",
            # timestamp inválido
            "timestamp,src,dst,porta,protocolo,bytes\n"
            "ontem,10.0.0.2,10.0.0.1,80,TCP,10\n",
            # só cabeçalho
            "timestamp,src,dst,porta,protocolo,bytes\n",
        ]
        for texto in casos:
            with self.assertRaises(ValueError, msg=texto):
                main_mod.carregar_csv(texto)
        with self.assertRaises(ValueError):
            main_mod.carregar_json("{json quebrado")
        with self.assertRaises(ValueError):
            main_mod.carregar_json("[]")


class TestAnalise(unittest.TestCase):
    def test_resumo_e_volume_por_hora(self):
        relatorio = main_mod.analisar(main_mod.carregar_csv(CSV_SIMPLES))
        self.assertEqual(relatorio["total_registros"], 3)
        self.assertEqual(relatorio["total_bytes"], 4200)
        self.assertEqual(relatorio["top_portas_destino"][0],
                         {"valor": 443, "total": 2})
        self.assertEqual(
            [(v["hora"], v["bytes"]) for v in relatorio["volume_por_hora"]],
            [("2026-12-17 14:00", 1200), ("2026-12-17 15:00", 3000)])
        self.assertEqual(relatorio["alertas"], [])

    def test_exemplo_dispara_os_tres_alertas(self):
        relatorio = main_mod.analisar(main_mod.gerar_registros_exemplo())
        tipos = {a["tipo"] for a in relatorio["alertas"]}
        self.assertEqual(tipos, {"possivel_varredura",
                                 "possivel_exfiltracao",
                                 "possivel_beacon"})
        for alerta in relatorio["alertas"]:
            self.assertTrue(alerta["recomendacao"])

    def test_limiares_configuraveis_desligam_alertas(self):
        relatorio = main_mod.analisar(
            main_mod.gerar_registros_exemplo(),
            limiar_portas=100, limiar_exfiltracao=10**12)
        tipos = {a["tipo"] for a in relatorio["alertas"]}
        self.assertNotIn("possivel_varredura", tipos)
        self.assertNotIn("possivel_exfiltracao", tipos)

    def test_beacon_irregular_nao_alerta(self):
        linhas = ["timestamp,src,dst,porta,protocolo,bytes"]
        for minuto in (0, 1, 17, 18, 55):  # intervalos bem irregulares
            linhas.append(f"2026-12-17T14:{minuto:02d}:00,192.168.0.5,"
                          "203.0.113.9,8443,TCP,100")
        relatorio = main_mod.analisar(
            main_mod.carregar_csv("\n".join(linhas) + "\n"))
        self.assertEqual(relatorio["alertas"], [])

    def test_ip_interno(self):
        self.assertTrue(main_mod.ip_interno("192.168.0.10"))
        self.assertTrue(main_mod.ip_interno("10.1.2.3"))
        self.assertTrue(main_mod.ip_interno("127.0.0.1"))
        self.assertFalse(main_mod.ip_interno("203.0.113.20"))
        self.assertFalse(main_mod.ip_interno("8.8.8.8"))

    def test_formatar_bytes(self):
        self.assertEqual(main_mod.formatar_bytes(512), "512 B")
        self.assertEqual(main_mod.formatar_bytes(1500), "1.5 KB")
        self.assertEqual(main_mod.formatar_bytes(18_000_000), "18.0 MB")


class TestCli(unittest.TestCase):
    def test_exemplo_texto(self):
        codigo, saida, _ = rodar(["--exemplo"])
        self.assertEqual(codigo, 0)
        self.assertIn("fictício", saida)
        self.assertIn("Possível varredura de portas", saida)
        self.assertIn("Possível exfiltração de dados", saida)
        self.assertIn("Possível beacon", saida)

    def test_exemplo_json_e_saida_em_arquivo(self):
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "relatorio.json"
            codigo, saida, _ = rodar(
                ["--exemplo", "--formato", "json", "--saida", str(destino)])
            self.assertEqual(codigo, 0)
            dados = json.loads(saida)
            self.assertGreater(dados["total_registros"], 0)
            self.assertEqual(json.loads(destino.read_text("utf-8")), dados)

    def test_gerar_exemplo_e_analisar_o_arquivo(self):
        with tempfile.TemporaryDirectory() as tmp:
            arquivo = Path(tmp) / "exemplo.csv"
            codigo, _, _ = rodar(["--gerar-exemplo", str(arquivo)])
            self.assertEqual(codigo, 0)
            self.assertTrue(arquivo.read_text("utf-8").startswith("timestamp,"))
            codigo, saida, _ = rodar([str(arquivo)])
            self.assertEqual(codigo, 0)
            self.assertIn("Alertas defensivos (3)", saida)

    def test_erros_da_cli(self):
        codigo, _, erros = rodar([])
        self.assertEqual(codigo, 2)
        self.assertIn("--exemplo", erros)
        codigo, _, erros = rodar(["nao-existe.csv"])
        self.assertEqual(codigo, 2)
        self.assertIn("não encontrado", erros)
        with tempfile.TemporaryDirectory() as tmp:
            ruim = Path(tmp) / "trafego.txt"
            ruim.write_text("qualquer coisa", encoding="utf-8")
            codigo, _, erros = rodar([str(ruim)])
            self.assertEqual(codigo, 2)
            self.assertIn("formato não suportado", erros)
        codigo, _, _ = rodar(["--exemplo", "--top", "0"])
        self.assertEqual(codigo, 2)

    def test_help_em_portugues_com_aviso_etico(self):
        texto = main_mod.criar_parser().format_help()
        self.assertIn("USO ÉTICO", texto)
        self.assertIn("--exemplo", texto)
        self.assertIn("Não captura pacotes", texto)


if __name__ == "__main__":
    unittest.main()
