# -*- coding: utf-8 -*-
"""Pruebas del carver sobre volcados: inspección, extracción y main()."""
import csv

import carvar_kdbx as ck
import kdbx_info as ki
import soporte
from comun import Volcado


def abrir(tmp_path, datos, **kw):
    ruta = soporte.volcado(tmp_path / "dump", datos, **kw)
    return Volcado(ruta)


def test_inspeccionar_completa_devuelve_longitud_relativa(tmp_path):
    kdbx = soporte.kdbx4()
    dump = abrir(tmp_path, kdbx, off=300000)
    estado, ver, tam = ck.inspeccionar(dump, 300000)
    assert (estado, ver) == (ki.ESTADO_COMPLETA, "v4.0")
    assert tam == len(kdbx)


def test_extraer_recupera_el_candidato_lejos_del_inicio(tmp_path):
    """Regresión: `extraer` restaba el offset absoluto y devolvía 0 bytes."""
    kdbx = soporte.kdbx4()
    dump = abrir(tmp_path, kdbx, off=300000)
    assert ck.extraer(dump, 300000) == kdbx


def test_extraer_respeta_un_tamano_explicito(tmp_path):
    kdbx = soporte.kdbx4()
    dump = abrir(tmp_path, kdbx, off=5000)
    assert ck.extraer(dump, 5000, 100) == kdbx[:100]


def test_extraer_cruzando_partes(tmp_path):
    kdbx = soporte.kdbx4()
    dump = abrir(tmp_path, kdbx, partes=7, off=1000)
    assert ck.extraer(dump, 1000) == kdbx


def test_firma_falsa_por_sha_no_se_guarda(tmp_path):
    dump = abrir(tmp_path, soporte.kdbx4(sha_valido=False))
    datos = dump.read(0, 4096)
    off = datos.find(ki.SIGNATURA)
    estado, _ver, tam = ck.inspeccionar(dump, off)
    assert estado == ki.ESTADO_FALSA_SHA
    assert tam is None


def test_cabecera_incompleta_es_parcial(tmp_path):
    kdbx = soporte.kdbx4()
    fin, _campos = ki.leer_tlvs(kdbx, 12, 4)
    dump = abrir(tmp_path, kdbx[:fin - 4], extra=0)
    estado, _ver, tam = ck.inspeccionar(dump, 0)
    assert estado == ki.ESTADO_PARCIAL
    assert tam is None


def test_campos_implausibles_es_firma_falsa(tmp_path):
    datos = bytearray(soporte.kdbx4())
    # EndOfHeader antes de los campos obligatorios
    datos[12] = 0
    datos[13:17] = (4).to_bytes(4, "little")
    dump = abrir(tmp_path, bytes(datos))
    estado, _ver, _tam = ck.inspeccionar(dump, 0)
    assert estado == ki.ESTADO_FALSA_CAMPOS


def test_kdbx3_se_copia_hasta_el_presupuesto(tmp_path):
    kdbx = soporte.kdbx3()
    dump = abrir(tmp_path, kdbx, off=4096)
    estado, ver, tam = ck.inspeccionar(dump, 4096)
    assert estado == ki.ESTADO_KDBX3 and ver == "v3.1"
    assert 0 < tam <= ck.MAX_STREAM


def test_version_no_soportada_se_ignora(tmp_path):
    datos = bytearray(soporte.kdbx4())
    datos[10:12] = (7).to_bytes(2, "little")
    dump = abrir(tmp_path, bytes(datos))
    assert ck.inspeccionar(dump, 0) is None


def test_describir_candidato(tmp_path):
    kdbx = soporte.kdbx4()
    texto = ck.describir_candidato(kdbx)
    assert "AES-256-CBC" in texto and "Argon2id" in texto and "gzip" in texto
    assert ck.describir_candidato(b"basura") == ""


def test_main_extrae_y_registra_el_candidato(tmp_path, monkeypatch):
    kdbx = soporte.kdbx4()
    volcado = soporte.volcado(tmp_path / "dump", kdbx, off=12000)
    salida = tmp_path / "kdbx"
    monkeypatch.setattr("sys.argv", ["carvar_kdbx.py", "--volcado", volcado,
                                     "--out", str(salida)])
    assert ck.main() == 0
    candidatos = sorted(p.name for p in salida.glob("*.kdbx"))
    assert candidatos == ["kdbx_estructura_001_v40.kdbx"]
    assert (salida / candidatos[0]).read_bytes() == kdbx
    with open(salida / "kdbx.csv", newline="") as f:
        filas = list(csv.reader(f))
    assert filas[0][-1] == "sha256"
    assert len(filas) == 2 and filas[1][0] == candidatos[0]


def test_main_deduplica_copias_identicas(tmp_path, monkeypatch):
    kdbx = soporte.kdbx4()
    volcado = soporte.volcado(tmp_path / "dump", kdbx + b"\x00" * 4096 + kdbx,
                              off=0)
    salida = tmp_path / "kdbx"
    monkeypatch.setattr("sys.argv", ["carvar_kdbx.py", "--volcado", volcado,
                                     "--out", str(salida)])
    assert ck.main() == 0
    assert len(list(salida.glob("*.kdbx"))) == 1


def test_main_sin_todos_no_guarda_streams_cortados(tmp_path, monkeypatch):
    kdbx = soporte.kdbx4()[:-40]
    volcado = soporte.volcado(tmp_path / "dump", kdbx, off=0, extra=0)
    salida = tmp_path / "kdbx"
    monkeypatch.setattr("sys.argv", ["carvar_kdbx.py", "--volcado", volcado,
                                     "--out", str(salida)])
    assert ck.main() == 0
    assert list(salida.glob("*.kdbx")) == []


def test_main_con_todos_guarda_el_cortado(tmp_path, monkeypatch):
    kdbx = soporte.kdbx4()[:-40]
    volcado = soporte.volcado(tmp_path / "dump", kdbx, off=0, extra=0)
    salida = tmp_path / "kdbx"
    monkeypatch.setattr("sys.argv", ["carvar_kdbx.py", "--volcado", volcado,
                                     "--out", str(salida), "--todos"])
    assert ck.main() == 0
    archivos = list(salida.glob("*.kdbx"))
    assert len(archivos) == 1
    datos = archivos[0].read_bytes()
    assert datos.startswith(ki.SIGNATURA) and len(datos) < len(kdbx) + 1


def test_main_sin_candidatos_termina_bien(tmp_path, monkeypatch, capsys):
    volcado = soporte.volcado(tmp_path / "dump", b"nada que ver" * 40)
    salida = tmp_path / "kdbx"
    monkeypatch.setattr("sys.argv", ["carvar_kdbx.py", "--volcado", volcado,
                                     "--out", str(salida)])
    assert ck.main() == 0
    assert "no hay" not in capsys.readouterr().out.lower()
