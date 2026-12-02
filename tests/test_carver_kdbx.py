# -*- coding: utf-8 -*-
"""Pruebas del carver de disco (`disco/carver_kdbx.py`)."""
import csv

import pytest

import carver_kdbx as cv
import kdbx_info
import soporte


def test_lector_no_escribe_y_conoce_el_tamano(tmp_path):
    ruta = tmp_path / "imagen.img"
    ruta.write_bytes(b"contenido" * 100)
    le = cv.Lector(str(ruta))
    try:
        assert le.tam == 900
        assert le.read(0, 9) == b"contenido"
        assert le.read(895, 100) == b"contenido"[-5:]
        assert le.read(-1, 4) == b""
    finally:
        le.close()


def test_recorrer_tlvs_y_campos():
    kdbx = soporte.kdbx4()
    fin, _avance, campos = cv.recorrer_tlvs(kdbx, 4)
    assert fin == len(soporte.cabecera_kdbx4())
    assert set(campos) >= {2, 3, 4, 7, 11}
    assert len(campos[4][0]) == 32


def test_recorrer_tlvs_sin_terminador():
    kdbx = soporte.kdbx4()[:30]
    fin, _avance, _campos = cv.recorrer_tlvs(kdbx, 4)
    assert fin is None


def test_inspeccionar_estructura_completa(tmp_path):
    ruta = tmp_path / "base.kdbx"
    kdbx = soporte.kdbx4()
    ruta.write_bytes(b"\x00" * 300 + kdbx)
    le = cv.Lector(str(ruta))
    try:
        estado, ver, tam = cv.inspeccionar(le, 300)
        assert estado == "KDBX4 ESTRUCTURA COMPLETA"
        assert ver == "v4.0"
        assert tam == len(kdbx)
    finally:
        le.close()


def test_inspeccionar_sha_incorrecto(tmp_path):
    ruta = tmp_path / "base.kdbx"
    ruta.write_bytes(soporte.kdbx4(sha_valido=False))
    le = cv.Lector(str(ruta))
    try:
        estado, _ver, tam = cv.inspeccionar(le, 0)
        assert estado.startswith("FALSA (sha256")
        assert tam is None
    finally:
        le.close()


def test_inspeccionar_stream_cortado(tmp_path):
    ruta = tmp_path / "base.kdbx"
    kdbx = soporte.kdbx4()
    ruta.write_bytes(kdbx[:-50])
    le = cv.Lector(str(ruta))
    try:
        estado, _ver, tam = cv.inspeccionar(le, 0)
        assert estado == "CABECERA OK, STREAM CORTADO"
        assert 0 < tam <= le.tam
    finally:
        le.close()


def test_inspeccionar_kdbx3_no_inventa_longitud(tmp_path):
    ruta = tmp_path / "base.kdbx"
    kdbx = soporte.kdbx3()
    ruta.write_bytes(kdbx)
    le = cv.Lector(str(ruta))
    try:
        estado, ver, tam = cv.inspeccionar(le, 0)
        assert estado.startswith("KDBX3 CANDIDATO")
        assert ver == "v3.1"
        assert tam == len(kdbx)
    finally:
        le.close()


def test_extraer_copia_exacta(tmp_path):
    ruta = tmp_path / "imagen.img"
    kdbx = soporte.kdbx4()
    ruta.write_bytes(b"\xff" * 128 + kdbx)
    salida = tmp_path / "copia.kdbx"
    le = cv.Lector(str(ruta))
    try:
        escritos, sha = cv.extraer(le, 128, len(kdbx), str(salida))
    finally:
        le.close()
    assert escritos == len(kdbx)
    assert salida.read_bytes() == kdbx
    assert len(sha) == 64 and not (tmp_path / "copia.kdbx.parcial").exists()


def test_buscar_firmas_cruzando_el_tramo(tmp_path, monkeypatch):
    monkeypatch.setattr(cv, "CHUNK", 16)
    ruta = tmp_path / "imagen.img"
    datos = bytearray(b"\x00" * 200)
    datos[10:18] = kdbx_info.SIGNATURA
    datos[60:68] = kdbx_info.SIGNATURA
    ruta.write_bytes(bytes(datos))
    le = cv.Lector(str(ruta))
    try:
        assert cv.buscar_firmas(le, 4) == [10, 60]
    finally:
        le.close()


def test_main_guarda_candidato_y_csv(tmp_path, monkeypatch):
    kdbx = soporte.kdbx4()
    ruta = tmp_path / "imagen.img"
    ruta.write_bytes(b"\x00" * 9000 + kdbx)
    salida = tmp_path / "salida"
    monkeypatch.setattr("sys.argv", ["carver_kdbx.py", "--dispositivo",
                                     str(ruta), "--salida", str(salida),
                                     "--bloque", "1024"])
    assert cv.main(preparada=True) == 0
    candidatos = list((salida / "candidatos").glob("*.kdbx"))
    assert len(candidatos) == 1
    assert candidatos[0].read_bytes() == kdbx
    with open(salida / "kdbx.csv", newline="") as f:
        filas = list(csv.reader(f))
    assert filas[0] == ["archivo", "version", "bytes", "estado", "offset",
                        "sha256"]
    assert filas[1][1] == "v4.0"


def test_main_rechaza_bloque_no_potencia_de_dos(tmp_path, monkeypatch):
    ruta = tmp_path / "imagen.img"
    ruta.write_bytes(b"\x00" * 1024)
    monkeypatch.setattr("sys.argv", ["carver_kdbx.py", "--dispositivo",
                                     str(ruta), "--salida",
                                     str(tmp_path / "s"), "--bloque", "1000"])
    with pytest.raises(SystemExit) as exc:
        cv.main(preparada=True)
    assert exc.value.code == 2
