# -*- coding: utf-8 -*-
"""Pruebas del minador del journal: estructuras ext4/JBD2 y recorrido completo."""
import pytest

import journal_miner as jm
import soporte


@pytest.fixture(autouse=True)
def limpio():
    """Cada prueba empieza sin estado global del minador."""
    jm.reiniciar()
    yield
    jm.reiniciar()


def ejecutar(tmp_path, imagen, *, nombre="vault.kdbx"):
    """Escribe la imagen y lanza el minador; devuelve el directorio de salida."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    ruta = tmp_path / "disco.img"
    ruta.write_bytes(imagen)
    salida = tmp_path / "rec"
    salida.mkdir()
    assert jm.main(["--dispositivo", str(ruta), "--salida", str(salida)],
                   preparada=True) == 0
    return salida


def candidatos(salida):
    carpeta = salida / "candidatos"
    return sorted(carpeta.iterdir()) if carpeta.is_dir() else []


# ------------------------------------------------------------------ unidad
def test_crc32c_coincide_con_la_version_bit_a_bit():
    def bit_a_bit(seed, datos):
        for byte in datos:
            seed ^= byte
            for _ in range(8):
                seed = (seed >> 1) ^ (0x82F63B78 if seed & 1 else 0)
        return seed

    for i in range(0, 256, 7):
        datos = bytes((i + j) % 256 for j in range(9))
        crudo = bytes((i * 37 + j) & 0xFF for j in range(20))
        assert jm.crc32c(0xFFFFFFFF, datos) == bit_a_bit(0xFFFFFFFF, datos)
        assert jm.crc32c(i, crudo) == bit_a_bit(i, crudo)


def test_walk_extents_lee_la_hoja():
    cabecera = bytearray(60)
    import struct
    struct.pack_into("<HHHHI", cabecera, 0, 0xF30A, 1, 4, 0, 0)
    struct.pack_into("<IHHI", cabecera, 12, 0, 5, 0, 100)
    assert jm.walk_extents(bytes(cabecera), 0) == [(0, 5, 100, False)]


def test_walk_extents_marca_no_inicializado():
    import struct
    cabecera = bytearray(60)
    struct.pack_into("<HHHHI", cabecera, 0, 0xF30A, 1, 4, 0, 0)
    struct.pack_into("<IHHI", cabecera, 12, 0, 32768 + 3, 0, 100)
    assert jm.walk_extents(bytes(cabecera), 0) == [(0, 3, 100, True)]


@pytest.mark.parametrize("magic,entries,emax,depth", [
    (0x0000, 1, 4, 0),       # mágico incorrecto
    (0xF30A, 0, 4, 0),       # sin entradas
    (0xF30A, 5, 4, 0),       # más entradas que huecos
    (0xF30A, 1, 4, 5),       # profundidad imposible
])
def test_walk_extents_rechaza_cabeceras_invalidas(magic, entries, emax, depth):
    import struct
    cabecera = bytearray(60)
    struct.pack_into("<HHHHI", cabecera, 0, magic, entries, emax, depth, 0)
    assert jm.walk_extents(bytes(cabecera), 0) == []


def test_parse_dirents_lee_nombres_y_para_en_basura():
    bloque = soporte.bloque_directorio("notas.kdbx", 42)
    assert jm.parse_dirents(bloque) == [(b"notas.kdbx", 42)]
    roto = bytearray(bloque)
    roto[0:4] = (0).to_bytes(4, "little")
    roto[4:6] = (6).to_bytes(2, "little")       # rec_len < 8 → corte
    assert jm.parse_dirents(bytes(roto)) == []


def test_parse_inode_y_validar_imagen():
    kdbx = soporte.kdbx4()
    raw = soporte.inodo_borrado(kdbx)
    img = jm.parse_inode(raw, 0, 12, 128)
    assert img["ino"] == 12 and img["size"] == len(kdbx)
    assert img["extents"] == [(0, 1, soporte.DATOS_INI, False)]
    assert jm.parse_inode(raw, 0, 12, 128) is not None


def test_validar_imagen_rechaza_modo_no_regular():
    kdbx = soporte.kdbx4()
    raw = bytearray(soporte.inodo_borrado(kdbx))
    raw[0:2] = (0x2000).to_bytes(2, "little")   # carácter, no fichero
    img = jm.parse_inode(bytes(raw), 0, 12, 128)
    assert jm.validar_imagen(img, bytes(raw), 0) is None


def test_validar_imagen_rechaza_fechas_imposibles():
    kdbx = soporte.kdbx4()
    raw = bytearray(soporte.inodo_borrado(kdbx))
    raw[12:16] = (0).to_bytes(4, "little")      # ctime anterior a 1990
    img = jm.parse_inode(bytes(raw), 0, 12, 128)
    assert jm.validar_imagen(img, bytes(raw), 0) is None


def test_kdbx_header_y_fin():
    kdbx = soporte.kdbx4()
    assert jm.kdbx_header(kdbx)[0] == 4
    assert jm.kdbx_fin(kdbx) == ("completo", len(kdbx))
    assert jm.kdbx_header(b"basura")[0] is None
    assert jm.clasificar(kdbx)[0].startswith("kdbx4")
    assert jm.clasificar(kdbx[:-30])[0] == "kdbx-cabecera"


def test_avanzar_log_da_la_vuelta_al_anillo(monkeypatch):
    monkeypatch.setitem(jm.__dict__, "_JSB", {"first": 5, "maxlen": 12})
    assert jm.avanzar_log(5) == 6
    assert jm.avanzar_log(11) == 5


# ------------------------------------------------------------- integración
def test_recupera_la_base_desde_el_inodo_vivo(tmp_path):
    kdbx = soporte.kdbx4()
    salida = ejecutar(tmp_path, soporte.imagen_ext4(kdbx))
    archivos = candidatos(salida)
    assert len(archivos) == 1
    assert archivos[0].read_bytes() == kdbx
    informe = (salida / "informe.txt").read_text()
    assert "kdbx4-ESTRUCTURA-COMPLETA" in informe
    assert "inode 12 (vault.kdbx)" in informe
    dirents = (salida / "dirents_kdbx.txt").read_text()
    assert "vault.kdbx" in dirents


def test_recupera_la_base_desde_el_journal(tmp_path):
    """El inodo vivo ya no existe: la imagen del journal es la única copia."""
    kdbx = soporte.kdbx4()
    imagen = soporte.imagen_ext4(
        kdbx, con_dirent=False, borrar_inodo_vivo=True,
        imagen_journal=soporte.inodo_borrado(kdbx))
    salida = ejecutar(tmp_path, imagen)
    archivos = candidatos(salida)
    assert len(archivos) == 1
    assert archivos[0].read_bytes() == kdbx


def test_sin_commit_no_hay_transaccion(tmp_path):
    kdbx = soporte.kdbx4()
    salida = ejecutar(tmp_path, soporte.imagen_ext4(kdbx, con_commit=False))
    assert candidatos(salida) == []
    assert "transacciones_descartadas=1" in (
        salida / "informe.txt").read_text()


def test_tag_corrupto_descarta_la_transaccion(tmp_path):
    kdbx = soporte.kdbx4()
    imagen = bytearray(soporte.imagen_ext4(kdbx))
    # flags imposibles (bit fuera de 0x0F) en el tag del descriptor
    off_tag = (soporte.JOURNAL_INI + 1) * soporte.BS + 18
    imagen[off_tag:off_tag + 2] = (0x30).to_bytes(2, "big")
    salida = ejecutar(tmp_path, bytes(imagen))
    assert candidatos(salida) == []


def test_dirent_que_no_es_kdbx_se_ignora(tmp_path):
    kdbx = soporte.kdbx4()
    imagen = soporte.imagen_ext4(kdbx, nombre="notas.txt")
    salida = ejecutar(tmp_path, imagen)
    assert candidatos(salida) == []
    assert "(ninguno)" in (salida / "informe.txt").read_text()


def test_dos_versiones_del_mismo_inodo(tmp_path):
    """Dos transacciones con imágenes distintas del inodo 12."""
    kdbx = soporte.kdbx4(payload=b"version uno" * 10)
    otro = soporte.kdbx4(payload=b"version dos, mas larga" * 10)
    imagen = soporte.imagen_ext4(kdbx, segunda=(otro, 52))
    salida = ejecutar(tmp_path, imagen)
    datos = {p.read_bytes() for p in candidatos(salida)}
    assert datos == {kdbx, otro}


def test_imagen_sin_journal_falla_con_mensaje(tmp_path):
    ruta = tmp_path / "vacia.img"
    ruta.write_bytes(b"\x00" * (soporte.BS * 8))
    salida = tmp_path / "rec"
    salida.mkdir()
    with pytest.raises((RuntimeError, OSError), match="superbloque"):
        jm.main(["--dispositivo", str(ruta), "--salida", str(salida)],
                preparada=True)


def test_reiniciar_permite_una_segunda_ejecucion(tmp_path):
    kdbx = soporte.kdbx4()
    primera = ejecutar(tmp_path / "uno", soporte.imagen_ext4(kdbx))
    assert len(candidatos(primera)) == 1
    jm.reiniciar()
    segunda = ejecutar(tmp_path / "dos", soporte.imagen_ext4(kdbx))
    assert len(candidatos(segunda)) == 1
