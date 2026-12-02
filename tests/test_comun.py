# -*- coding: utf-8 -*-
"""Pruebas de las primitivas de lectura y de escaneo de `comun`."""
import struct

import soporte
from comun import Volcado, find_offsets, find_marker, find_byte, cajas_fin


def test_read_cruzando_fronteras_de_parte(tmp_path):
    datos = bytes(range(256)) * 20
    dump = Volcado(soporte.volcado(tmp_path / "d", datos, partes=5))
    assert dump.read(0, len(datos)) == datos
    assert dump.read(100, 300) == datos[100:400]


def test_read_fuera_de_rango(tmp_path):
    dump = Volcado(soporte.volcado(tmp_path / "d", b"x" * 100))
    assert dump.read(-1, 10) == b""
    assert dump.read(0, 0) == b""
    assert dump.read(dump.size, 10) == b""
    assert dump.read(96, 100).startswith(b"xxxx")


def test_find_offsets_cruza_el_limite_de_parte(tmp_path):
    sig = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5"
    datos = bytearray(b"\x00" * 4096)
    datos[2045:2053] = sig                  # parte 2 empieza en 2048
    dump = Volcado(soporte.volcado(tmp_path / "d", bytes(datos), partes=2))
    assert list(find_offsets(dump, sig)) == [2045]


def test_find_offsets_varias_apariciones_y_limites(tmp_path):
    datos = b"A" * 10 + b"SIG" + b"B" * 10 + b"SIG" + b"C" * 10
    dump = Volcado(soporte.volcado(tmp_path / "d", datos))
    assert list(find_offsets(dump, b"SIG")) == [10, 23]
    assert list(find_offsets(dump, b"SIG", start=11)) == [23]
    assert list(find_offsets(dump, b"SIG", start=11, end=20)) == []


def test_find_offsets_firma_mas_larga_que_el_tramo(tmp_path):
    datos = b"\x00" * 100 + b"firma-larga" + b"\x00" * 100
    dump = Volcado(soporte.volcado(tmp_path / "d", datos))
    assert list(find_offsets(dump, b"firma-larga", chunk=4)) == [100]


def test_find_marker_respeta_el_rango(tmp_path):
    datos = b"\x00" * 50 + b"FIN" + b"\x00" * 50 + b"FIN"
    dump = Volcado(soporte.volcado(tmp_path / "d", datos))
    assert find_marker(dump, 0, dump.size, b"FIN") == 50
    assert find_marker(dump, 51, dump.size, b"FIN") == 103
    assert find_marker(dump, 0, 50, b"FIN") is None
    assert find_byte(dump, 0, dump.size, 0x46) == 50


def test_phys_y_rango_de(tmp_path):
    datos = b"y" * 4096
    ruta = soporte.volcado(tmp_path / "d", datos)
    import json
    import os
    mapa = json.load(open(os.path.join(ruta, "mapa.json")))
    mapa["rangos"] = [{"dump_off": 0, "len": 2000, "tipo": "ram", "phys": 0x1000},
                      {"dump_off": 2000, "len": 2096, "tipo": "swap"}]
    with open(os.path.join(ruta, "mapa.json"), "w") as f:
        json.dump(mapa, f)
    dump = Volcado(ruta)
    assert dump.phys(0) == 0x1000
    assert dump.phys(1999) == 0x1000 + 1999
    assert dump.phys(2000) is None            # swap: no hay dirección física
    assert dump.phys(9000) is None
    assert dump.rango_de(2500)["tipo"] == "swap"
    assert dump.rango_de(9000) is None


def test_cajas_fin_recorre_iso_bmff(tmp_path):
    caja1 = struct.pack(">I", 16) + b"ftyp" + b"isom" + b"\x00" * 4
    caja2 = struct.pack(">I", 24) + b"mdat" + b"\x00" * 16
    datos = b"\x00" * 32 + caja1 + caja2
    dump = Volcado(soporte.volcado(tmp_path / "d", datos))
    assert cajas_fin(dump, 32) == 32 + 40
    assert cajas_fin(dump, 0) is None          # caja de tamaño 0 → no avanza


def test_cajas_fin_acepta_tamano_de_64_bits(tmp_path):
    grande = struct.pack(">I", 1) + b"ftyp" + struct.pack(">Q", 32) + b"\x00" * 16
    dump = Volcado(soporte.volcado(tmp_path / "d", grande))
    assert cajas_fin(dump, 0) == 32
