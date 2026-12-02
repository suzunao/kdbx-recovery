# -*- coding: utf-8 -*-
"""Utilidades compartidas por las pruebas: fabrican imágenes sintéticas.

Todo se construye en memoria y se escribe en `tmp_path`: ni discos reales ni
bases KeePass de verdad. Los bytes siguen las estructuras que leen los módulos
(ext4 + JBD2 para el minador, KDBX 3/4 para los carvers).
"""
import json
import os
import struct

# ------------------------------------------------------------------ KDBX
CIFRADO_AES = bytes.fromhex("31c1f2e6bf714350be5805216afc5aff")
CIFRADO_CHACHA = bytes.fromhex("d6038a2b8b6f4cb5a524339a31dbb59a")
KDF_ARGON2ID = bytes.fromhex("9e298b1956db4773b23dfc3ec6f0a1e6")
KDF_ARGON2D = bytes.fromhex("ef636ddf8c29444b91f7a9a403e30a0c")
KDF_AES4 = bytes.fromhex("7c02bb8279a74ac0927d114a00648238")


def variante(entradas, version=0x0100):
    """Diccionario de variantes KDBX 4 a partir de (clave, tipo, valor)."""
    crudo = struct.pack("<H", version)
    for clave, tipo, valor in entradas:
        if tipo == 0x18:
            valor = valor.encode("utf-8")
        elif tipo == 0x04:
            valor = struct.pack("<I", valor)
        elif tipo == 0x05:
            valor = struct.pack("<Q", valor)
        elif tipo == 0x08:
            valor = b"\x01" if valor else b"\x00"
        elif tipo == 0x42:
            valor = bytes(valor)
        clave = clave.encode("utf-8")
        crudo += bytes([tipo]) + struct.pack("<I", len(clave)) + clave
        crudo += struct.pack("<I", len(valor)) + valor
    return crudo + b"\x00"


def kdf_argon2(iteraciones=3, memoria=64 << 20, paralelismo=2):
    return variante([("$UUID", 0x42, KDF_ARGON2ID),
                     ("V", 0x04, 0x13),
                     ("I", 0x05, iteraciones),
                     ("M", 0x05, memoria),
                     ("P", 0x04, paralelismo),
                     ("S", 0x42, b"sal" * 8)])


def kdf_aes( rondas=60000):
    return variante([("$UUID", 0x42, KDF_AES4),
                     ("V", 0x04, 0x13),
                     ("R", 0x05, rondas),
                     ("S", 0x42, b"sal" * 8)])


def _tlvs(campos, ancho):
    fmt = "<I" if ancho == 4 else "<H"
    out = b""
    for tipo, valor in campos:
        out += bytes([tipo]) + struct.pack(fmt, len(valor)) + valor
    return out + b"\x00" + struct.pack(fmt, 4) + b"\r\n\r\n"


def cabecera_kdbx4(kdf=None, cifrado=CIFRADO_AES, compresion=1, semilla=b"M" * 32):
    campos = [(2, cifrado), (3, struct.pack("<I", compresion)), (4, semilla),
              (7, b"I" * 16), (11, kdf or kdf_argon2())]
    return b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5" + struct.pack("<HH", 0, 4) + \
        _tlvs(campos, 4)


def kdbx4(payload=b"contenido secreto" * 8, kdf=None, sha_valido=True,
          comprimir=True, cifrado=CIFRADO_AES, compresion=1):
    """Base KDBX 4 completa con terminador de stream."""
    cab = cabecera_kdbx4(kdf=kdf, cifrado=cifrado, compresion=compresion)
    digest = b"\x00" * 32
    if sha_valido:
        import hashlib
        digest = hashlib.sha256(cab).digest()
    out = cab + digest + b"H" * 32
    piezas = [payload, b"segunda" * 10] if comprimir else [payload]
    for pieza in piezas:
        out += b"H" * 32 + struct.pack("<I", len(pieza)) + pieza
    return out + b"H" * 32 + struct.pack("<I", 0)


def kdbx3(payload=b"bloque cifrado" * 4):
    campos = [(2, CIFRADO_AES), (3, struct.pack("<I", 1)), (4, b"M" * 32),
              (5, b"T" * 32), (6, struct.pack("<Q", 60000)), (7, b"I" * 16),
              (8, b"P" * 32), (9, b"B" * 32), (10, struct.pack("<I", 2))]
    return b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5" + struct.pack("<HH", 1, 3) + \
        _tlvs(campos, 2) + payload


# --------------------------------------------------------------- volcados
def volcado(destino, datos, partes=1, off=0, relleno=b"\x00", extra=64):
    """Escribe un volcado partido con `mapa.json` y devuelve su ruta."""
    destino = str(destino)
    os.makedirs(destino, exist_ok=True)
    total = off + len(datos) + extra
    bruto = bytearray(relleno * total)
    bruto[off:off + len(datos)] = datos
    tam = (total + partes - 1) // partes
    nombres = []
    for i in range(partes):
        trozo = bruto[i * tam:(i + 1) * tam]
        nombre = "parte-%03d.bin" % i
        with open(os.path.join(destino, nombre), "wb") as f:
            f.write(trozo)
        nombres.append({"nombre": nombre})
    mapa = {"partes": nombres,
            "rangos": [{"dump_off": 0, "len": total, "tipo": "ram",
                        "phys": 0x1000}]}
    with open(os.path.join(destino, "mapa.json"), "w") as f:
        json.dump(mapa, f)
    return destino


# ------------------------------------------------------- imagen ext4/JBD2
BS = 1024                 # tamaño de bloque de la imagen de laboratorio
BLOQUES = 256
TABLA_INODOS = 10         # bloque donde empieza la tabla de inodos
BLOQUES_TABLA = 4         # 32 inodos * 128 B = 4096 B
INODOS_POR_GRUPO = 32
INODO_JOURNAL = 8
INODO_DATOS = 12
JOURNAL_INI = 20
JOURNAL_BLOQUES = 24
DATOS_INI = 48


def _inodo(mode, tam, extents, ctime=1700000000, dtime=0, links=1):
    """Inodo ext4 de 128 bytes con un árbol de extents de un nivel."""
    raw = bytearray(128)
    struct.pack_into("<H", raw, 0, mode)
    struct.pack_into("<I", raw, 4, tam & 0xFFFFFFFF)
    struct.pack_into("<I", raw, 8, ctime)          # atime
    struct.pack_into("<I", raw, 12, ctime)         # ctime
    struct.pack_into("<I", raw, 16, ctime)         # mtime
    struct.pack_into("<I", raw, 20, dtime)         # dtime
    struct.pack_into("<H", raw, 26, links)
    struct.pack_into("<I", raw, 32, 0x80000)       # EXTENTS_FL
    struct.pack_into("<HHHHI", raw, 40, 0xF30A, len(extents), 4, 0, 0)
    for i, (logico, largo, fisico) in enumerate(extents):
        struct.pack_into("<IHHI", raw, 52 + i * 12, logico, largo,
                         fisico >> 32, fisico & 0xFFFFFFFF)
    return bytes(raw)


def _dirent(nombre, ino, rec_len, tipo=1):
    crudo = struct.pack("<IHBB", ino, rec_len, len(nombre), tipo) + nombre
    return crudo + b"\x00" * (rec_len - len(crudo))


def bloque_directorio(nombre, ino):
    """Bloque de directorio con una entrada y relleno hasta el final."""
    nombre = nombre.encode("utf-8") if isinstance(nombre, str) else nombre
    rec = 8 + len(nombre)
    rec += (-rec) % 4
    primero = _dirent(nombre, ino, rec)
    return primero + _dirent(b"", 0, BS - rec)


def _superbloque(inodos=BLOQUES * 4, bloques=BLOQUES, log_bs=0,
                 blocks_per_group=8192, inodes_per_group=INODOS_POR_GRUPO):
    sb = bytearray(1024)
    struct.pack_into("<I", sb, 0, inodos)
    struct.pack_into("<I", sb, 4, bloques)
    struct.pack_into("<I", sb, 20, 1)              # first_data_block (1 KiB)
    struct.pack_into("<I", sb, 24, log_bs)
    struct.pack_into("<I", sb, 32, blocks_per_group)
    struct.pack_into("<I", sb, 40, inodes_per_group)
    struct.pack_into("<H", sb, 56, 0xEF53)
    struct.pack_into("<H", sb, 88, 128)            # inode_size
    struct.pack_into("<I", sb, 92, 0x4)            # HAS_JOURNAL
    struct.pack_into("<I", sb, 96, 0x0)            # incompat
    struct.pack_into("<I", sb, 224, INODO_JOURNAL)  # s_journal_inum
    struct.pack_into("<H", sb, 254, 32)            # desc_size
    return bytes(sb)


def bloque_journal_sb(blocksize=BS, maxlen=JOURNAL_BLOQUES, first=1, seq=1,
                      incompat=0, uuid=b"U" * 16):
    b = bytearray(BS)
    struct.pack_into(">III", b, 0, 0xC03B3998, 4, 0)
    struct.pack_into(">IIIII", b, 12, blocksize, maxlen, first, seq, 0)
    struct.pack_into(">III", b, 36, 0, incompat, 0)
    b[48:64] = uuid
    return bytes(b)


def bloque_cabecera(tipo, seq):
    b = bytearray(BS)
    struct.pack_into(">III", b, 0, 0xC03B3998, tipo, seq)
    return b


def bloque_descriptor(bns, seq=1, flags=2):
    """Descriptor con un tag por bloque; el último lleva LAST_TAG."""
    b = bloque_cabecera(1, seq)
    p = 12
    for i, bn in enumerate(bns):
        ultimo = i == len(bns) - 1
        struct.pack_into(">I", b, p, bn)
        struct.pack_into(">H", b, p + 6, flags | (8 if ultimo else 0))
        p += 8
    return b


def bloque_commit(seq=1, segundos=1700000000):
    b = bloque_cabecera(2, seq)
    struct.pack_into(">Q", b, 48, segundos)   # h_commit_sec
    return b


def imagen_ext4(kdbx, *, nombre="vault.kdbx", con_commit=True, con_dirent=True,
                borrar_inodo_vivo=False, imagen_journal=None,
                imagen_en_bloque=11, segunda=None):
    """Imagen ext4 mínima con journal JBD2 y una base KDBX en disco.

    Estructura: superbloque (1 KiB), GDT en el bloque 2, tabla de inodos en el
    10, journal JBD2 en el 20 y el contenido de la base a partir del bloque 48.

    * `imagen_journal`: imagen de inodo que se escribe dentro de un bloque de
      la tabla de inodos, viajando en el journal. Es lo que recupera el minador
      cuando el inodo vivo ya no existe.
    * `segunda`: (kdbx, bloque_físico) para simular una segunda versión del
      mismo inodo en otra transacción del journal.
    """
    img = bytearray(BLOQUES * BS)
    img[1024:2048] = _superbloque()

    # descriptor de grupo 0 → bg_inode_table_lo
    struct.pack_into("<I", img, 2 * BS + 8, TABLA_INODOS)

    # journal: extents contiguos
    journal = _inodo(0x81A0, JOURNAL_BLOQUES * BS,
                     [(0, JOURNAL_BLOQUES, JOURNAL_INI)])
    base = TABLA_INODOS * BS + (INODO_JOURNAL - 1) * 128
    img[base:base + 128] = journal

    # contenido de la base
    nbloques = max(1, (len(kdbx) + BS - 1) // BS)
    datos = _inodo(0x81A4, len(kdbx), [(0, nbloques, DATOS_INI)],
                   dtime=1700000100 if borrar_inodo_vivo else 0,
                   links=0 if borrar_inodo_vivo else 1)
    base = TABLA_INODOS * BS + (INODO_DATOS - 1) * 128
    img[base:base + 128] = b"\x00" * 128 if borrar_inodo_vivo else datos
    img[DATOS_INI * BS:DATOS_INI * BS + len(kdbx)] = kdbx

    # journal JBD2: superbloque + transacciones
    off_j = JOURNAL_INI * BS
    img[off_j:off_j + BS] = bloque_journal_sb()

    bns, bloques = [], []
    if con_dirent:
        bns.append(60)
        bloques.append(bloque_directorio(nombre, INODO_DATOS))
    if imagen_journal is not None:
        tabla = bytearray(BS)
        tabla[3 * 128:4 * 128] = imagen_journal      # inodo 12 en el bloque 11
        bns.append(imagen_en_bloque)
        bloques.append(bytes(tabla))

    idx = 1
    if bns:
        img[off_j + idx * BS:off_j + (idx + 1) * BS] = bloque_descriptor(bns)
        idx += 1
        for bloque in bloques:
            img[off_j + idx * BS:off_j + (idx + 1) * BS] = bloque
            idx += 1
        if con_commit:
            img[off_j + idx * BS:off_j + (idx + 1) * BS] = bloque_commit()
            idx += 1

    if segunda is not None:
        otro, fisico = segunda
        img[fisico * BS:fisico * BS + len(otro)] = otro
        tabla = bytearray(BS)
        tabla[3 * 128:4 * 128] = _inodo(
            0x81A4, len(otro), [(0, max(1, (len(otro) + BS - 1) // BS), fisico)])
        img[off_j + idx * BS:off_j + (idx + 1) * BS] = bloque_descriptor(
            [imagen_en_bloque], seq=2)
        img[off_j + (idx + 1) * BS:off_j + (idx + 2) * BS] = bytes(tabla)
        if con_commit:
            img[off_j + (idx + 2) * BS:off_j + (idx + 3) * BS] = bloque_commit(
                seq=2, segundos=1700000500)
    return bytes(img)



def inodo_borrado(kdbx, fisico=DATOS_INI):
    """Imagen de inodo ya borrado (links 0, dtime puesto) para el journal."""
    nbloques = max(1, (len(kdbx) + BS - 1) // BS)
    return _inodo(0x81A4, len(kdbx), [(0, nbloques, fisico)],
                  dtime=1700000100, links=0)
