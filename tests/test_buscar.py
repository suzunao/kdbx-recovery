# -*- coding: utf-8 -*-
"""Pruebas del barrido por tramos de `buscar` (sin duplicar el solape)."""
import re

import buscar
import soporte
from comun import Volcado


def volcado(tmp_path, datos, partes=1):
    return Volcado(soporte.volcado(tmp_path / "d", datos, partes=partes))


def referencia(datos, patron):
    return [m.start() for m in patron.finditer(datos)]


def test_sin_duplicados_en_el_solape(tmp_path):
    """Regresión: una coincidencia en la cola del tramo se contaba dos veces."""
    datos = (b"x" * 20 + b"CLAVE") * 12
    patron = re.compile(b"CLAVE")
    dump = volcado(tmp_path, datos)
    vistos = [off for off, _m in buscar.iterar_coincidencias(
        dump, patron, tramo=64, solape=16)]
    assert vistos == referencia(datos, patron)


def test_coincidencia_justo_en_la_frontera(tmp_path):
    datos = bytearray(b"\x00" * 200)
    datos[62:70] = b"FRONTERA"
    patron = re.compile(b"FRONTERA")
    dump = volcado(tmp_path, bytes(datos))
    vistos = [off for off, _m in buscar.iterar_coincidencias(
        dump, patron, tramo=64, solape=16)]
    assert vistos == [62]


def test_coincidencia_mas_larga_que_el_tramo(tmp_path):
    datos = b"\x00" * 30 + b"firma-muy-larga" + b"\x00" * 30
    patron = re.compile(b"firma-muy-larga")
    dump = volcado(tmp_path, datos)
    vistos = [off for off, _m in buscar.iterar_coincidencias(
        dump, patron, tramo=8, solape=16)]
    assert vistos == [30]


def test_varias_partes_del_volcado(tmp_path):
    datos = b"a" * 100 + b"AGUJA" + b"b" * 100 + b"AGUJA"
    patron = re.compile(b"AGUJA")
    dump = volcado(tmp_path, datos, partes=5)
    vistos = [off for off, _m in buscar.iterar_coincidencias(
        dump, patron, tramo=40, solape=8)]
    assert vistos == referencia(datos, patron)


def test_main_escribe_el_resultado(tmp_path, monkeypatch):
    datos = b"contacto: ana@example.org\n" * 3
    ruta = soporte.volcado(tmp_path / "d", datos)
    salida = tmp_path / "busquedas.txt"
    monkeypatch.setattr("sys.argv", ["buscar.py", "--volcado", ruta,
                                     "--texto", "ana@example.org",
                                     "--out", str(salida)])
    assert buscar.main() == 0
    texto = salida.read_text()
    assert "texto 'ana@example.org'" in texto
    assert texto.count("off=") == 3


def test_main_limita_con_max(tmp_path, monkeypatch):
    datos = b"ana@example.org\n" * 10
    ruta = soporte.volcado(tmp_path / "d", datos)
    salida = tmp_path / "b.txt"
    monkeypatch.setattr("sys.argv", ["buscar.py", "--volcado", ruta,
                                     "--texto", "ana@", "--max", "4",
                                     "--out", str(salida)])
    assert buscar.main() == 0
    assert salida.read_text().count("off=") == 4


def test_main_valida_max_y_contexto(tmp_path, monkeypatch, capsys):
    ruta = soporte.volcado(tmp_path / "d", b"x" * 100)
    monkeypatch.setattr("sys.argv", ["buscar.py", "--volcado", ruta,
                                     "--texto", "x", "--max", "0"])
    assert buscar.main() == 1
    assert "--max" in capsys.readouterr().out
    monkeypatch.setattr("sys.argv", ["buscar.py", "--volcado", ruta,
                                     "--texto", "x", "--contexto", "-1"])
    assert buscar.main() == 1
    assert "--contexto" in capsys.readouterr().out


def test_regex_invalida(tmp_path, monkeypatch, capsys):
    ruta = soporte.volcado(tmp_path / "d", b"x" * 100)
    monkeypatch.setattr("sys.argv", ["buscar.py", "--volcado", ruta,
                                     "--regex", "("])
    assert buscar.main() == 1
    assert "regex inválida" in capsys.readouterr().out
