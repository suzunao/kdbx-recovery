# -*- coding: utf-8 -*-
"""Pruebas de `kdbx_info`: cabecera, cifrado, KDF y recorrido del stream."""
import json
import struct

import pytest

import kdbx_info as ki
import soporte


def test_cabecera_kdbx4_completa():
    datos = soporte.kdbx4()
    info = ki.analizar(datos)
    assert info["estado"] == ki.ESTADO_COMPLETA
    assert info["version"] == "v4.0"
    assert info["longitud"] == len(datos)
    assert info["info"]["cifrado"] == "AES-256-CBC"
    assert info["info"]["compresion"] == "gzip"
    assert info["info"]["kdf"]["nombre"] == "Argon2id"
    assert info["info"]["kdf"]["iteraciones"] == 3
    assert info["info"]["kdf"]["memoria_mib"] == 64
    assert info["info"]["kdf"]["paralelismo"] == 2


def test_cabecera_dos_bloques_termina_en_el_ultimo():
    datos = soporte.kdbx4(payload=b"x" * 10)
    info = ki.analizar(datos)
    assert info["estado"] == ki.ESTADO_COMPLETA
    # el terminador son 36 B al final: 32 de HMAC + longitud 0
    assert info["longitud"] == len(datos)


def test_kdf_aes_kdbx4_expone_rondas():
    datos = soporte.kdbx4(kdf=soporte.kdf_aes(rondas=12345))
    info = ki.analizar(datos)
    assert info["info"]["kdf"] == {"nombre": "AES-KDF (KDBX 4)",
                                   "rondas": 12345}


def test_cifrado_chacha20_y_sin_compresion():
    datos = soporte.kdbx4(cifrado=soporte.CIFRADO_CHACHA, compresion=0)
    det = ki.analizar(datos)["info"]
    assert det["cifrado"] == "ChaCha20"
    assert det["compresion"] == "ninguna"


def test_cifrado_desconocido_no_inventa_nombre():
    datos = soporte.kdbx4(cifrado=b"\x00" * 16)
    det = ki.analizar(datos)["info"]
    assert det["cifrado"].startswith("desconocido (00000000-")


def test_kdbx3_es_candidato_sin_longitud():
    datos = soporte.kdbx3()
    info = ki.analizar(datos)
    assert info["estado"] == ki.ESTADO_KDBX3
    assert info["longitud"] is None
    assert info["info"]["kdf"] == {"nombre": "AES-KDF (KDBX 3)",
                                   "rondas": 60000}


def test_sha256_de_cabecera_incorrecto_es_firma_falsa():
    datos = bytearray(soporte.kdbx4(sha_valido=False))
    info = ki.analizar(bytes(datos))
    assert info["estado"] == ki.ESTADO_FALSA_SHA
    assert info["longitud"] is None


def test_stream_cortado_devuelve_longitud_parcial():
    datos = soporte.kdbx4()
    info = ki.analizar(datos[:-40])
    assert info["estado"] == ki.ESTADO_CORTADO
    assert 0 < info["longitud"] <= len(datos) - 40


def test_stream_con_longitud_imposible_es_corrupto():
    datos = bytearray(soporte.kdbx4())
    cab = ki.cabecera(bytes(datos))
    p = cab["fin"] + 64
    struct.pack_into("<I", datos, p + 32, 0x7FFFFFFF)
    assert ki.analizar(bytes(datos))["estado"] == ki.ESTADO_CORRUPTO


def test_cabecera_sin_terminador_es_parcial():
    datos = soporte.kdbx4()
    fin, campos = ki.leer_tlvs(datos, 12, 4)
    assert fin is not None and 0 in campos
    info = ki.analizar(datos[:fin - 8])
    assert info["estado"] == ki.ESTADO_PARCIAL
    assert "sin terminador" in info["motivo"]


@pytest.mark.parametrize("version", [(0, 5), (0, 1), (0, 9)])
def test_version_mayor_no_soportada(version):
    datos = bytearray(soporte.kdbx4())
    struct.pack_into("<HH", datos, 8, version[0], version[1])
    info = ki.analizar(bytes(datos))
    assert info["estado"] == ki.ESTADO_PARCIAL
    assert "versión mayor" in info["motivo"]


def test_firma_ausente():
    info = ki.analizar(b"no soy una base" * 10)
    assert info["estado"] == ki.ESTADO_PARCIAL
    assert "firma" in info["motivo"]


def test_faltan_campos_obligatorios():
    datos = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5" + struct.pack("<HH", 0, 4)
    datos += bytes([2]) + struct.pack("<I", 16) + b"C" * 16
    datos += b"\x00" + struct.pack("<I", 4) + b"\r\n\r\n"
    with pytest.raises(ki.CabeceraInvalida, match="faltan campos"):
        ki.cabecera(datos)


def test_diccionario_de_variantes_tipos_conocidos():
    dicc = ki.leer_diccionario_variante(
        soporte.variante([("I", 0x05, 7), ("R", 0x04, 5), ("V", 0x08, True),
                          ("S", 0x42, b"abc"), ("N", 0x18, "texto")]))
    assert dicc == {"I": 7, "R": 5, "V": True, "S": b"abc", "N": "texto"}


def test_diccionario_de_variantes_tipo_desconocido():
    crudo = struct.pack("<H", 0x100) + b"\x77" + struct.pack("<I", 1) + b"k"
    crudo += struct.pack("<I", 0) + b"\x00"
    with pytest.raises(ki.CabeceraInvalida, match="tipo de variante"):
        ki.leer_diccionario_variante(crudo)


def test_diccionario_de_variantes_truncado():
    with pytest.raises(ki.CabeceraInvalida):
        ki.leer_diccionario_variante(struct.pack("<H", 0x100) + b"\x04")
    with pytest.raises(ki.CabeceraInvalida, match="sin terminador"):
        ki.leer_diccionario_variante(
            struct.pack("<H", 0x100) + b"\x04" + struct.pack("<I", 1) + b"k"
            + struct.pack("<I", 4) + struct.pack("<I", 1))


def test_describir_sobrevive_a_kdf_ilegible():
    datos = bytearray(soporte.kdbx4())
    cab = ki.cabecera(bytes(datos))
    cab["campos"][11] = [b"\x00\x01\x04"]      # diccionario truncado
    det = ki.describir(cab)
    assert det["kdf"] is None                  # no se inventa parámetros
    assert det["cifrado"] == "AES-256-CBC"


def test_analizar_no_lanza_con_basura():
    for crudo in (b"", b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5", b"\xff" * 64):
        info = ki.analizar(crudo)
        assert info["estado"] == ki.ESTADO_PARCIAL


def test_inspeccionar_archivo_y_texto(tmp_path):
    ruta = tmp_path / "base.kdbx"
    datos = soporte.kdbx4()
    ruta.write_bytes(datos)
    info = ki.inspeccionar_archivo(str(ruta))
    assert info["sha256_cabecera"] is True
    assert info["bytes"] == len(datos)
    texto = ki.formatear(info)
    assert "KDBX 4.0" in texto
    assert "Argon2id" in texto
    assert "sha256 OK" in texto


def test_inspeccionar_archivo_sin_sha(tmp_path):
    ruta = tmp_path / "corta.kdbx"
    ruta.write_bytes(soporte.kdbx3())
    info = ki.inspeccionar_archivo(str(ruta))
    assert info["sha256_cabecera"] is None
    assert "sin verificar" in ki.formatear(info)


def test_cli_salida_json_y_codigo(tmp_path, capsys):
    buena = tmp_path / "a.kdbx"
    buena.write_bytes(soporte.kdbx4())
    mala = tmp_path / "b.kdbx"
    mala.write_bytes(b"basura" * 20)
    assert ki.main([str(buena)]) == 0
    assert "KDBX 4.0" in capsys.readouterr().out
    assert ki.main([str(buena), "--json"]) == 0
    datos = json.loads(capsys.readouterr().out)
    assert datos[0]["estado"] == ki.ESTADO_COMPLETA
    assert ki.main([str(mala)]) == 1
    assert ki.main([str(tmp_path / "no-existe.kdbx")]) == 1
