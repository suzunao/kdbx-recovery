#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Minador genérico del journal ext4 (JBD2) para recuperar archivos borrados.

Todo es de SOLO LECTURA sobre --dispositivo; lo único que se escribe es en
--salida (informe.txt, dirents_kdbx.txt y candidatos/).

Flujo:
  1. Superbloque ext4 (offset 1024) → grupo → descriptor de grupo →
     tabla de inodes → inodo del journal (s_journal_inum, normalmente 8)
     → SUS EXTENTS (o mapa de bloques tradicional como respaldo)
  2. Superbloque del journal: mágico JBD2 0xC03B3998 → blocksize, maxlen,
     first, seq, start, incompat
  3. Tamaño del tag determinado por CSUM_V2, CSUM_V3 y 64BIT.
  4. Recorrido de transacciones: descriptor (secuencia + tags) → bloques de
     datos → commit.  Flag de fin de tags: JBD2_FLAG_LAST_TAG = 8
  5. En los bloques de datos del journal se busca:
       · dirents con nombres que terminan en .kdbx (sin distinción de mayúsc.)
       · imágenes de inode dentro de bloques de la tabla de inodes
  6. Reconstrucción por extents y conservación exclusiva de KDBX.

Constantes JBD2 tomadas de <linux/jbd2.h> (verificadas, NO de memoria):
  JBD2_MAGIC_NUMBER        = 0xC03B3998
  JBD2_DESCRIPTOR_BLOCK    = 1     JBD2_COMMIT_BLOCK      = 2
  JBD2_SUPERBLOCK_V1       = 3     JBD2_SUPERBLOCK_V2     = 4
  JBD2_REVOKE_BLOCK        = 5
  JBD2_FLAG_LAST_TAG       = 8
  JBD2_FEATURE_INCOMPAT_REVOKE   = 0x1     _64BIT   = 0x2
  JBD2_FEATURE_INCOMPAT_CSUM_V2  = 0x8     _CSUM_V3 = 0x10

Uso:
  sudo python3 journal_miner.py --dispositivo /dev/sdb2 --salida ./rec
"""
import argparse
import bisect
import datetime
import hashlib
import os
import re
import struct
import sys
import time

KDBX = bytes([0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5])
JBD2_MAGIC = 0xC03B3998
DESC, COMMIT, SBV1, SBV2, REVOKE = 1, 2, 3, 4, 5
LAST_TAG = 8                                  # JBD2_FLAG_LAST_TAG
INC_REVOKE, INC_64BIT = 0x1, 0x2
INC_CSUM_V2, INC_CSUM_V3 = 0x8, 0x10
EXT4_INCOMPAT_64BIT = 0x80                    # ext4: 64 bits (GDT y contadores)
EXT4_INCOMPAT_META_BG = 0x10
EXT4_COMPAT_HAS_JOURNAL = 0x4
EXTENTS_FL = 0x80000
MAX_BLOQUE = 4 << 20
TS_MIN = 631152000                            # 1990-01-01: antes es basura
MAX_TAM = 512 << 20                           # tamaño creíble máx. (512 MiB)
MAX_IMG_INO = 20                              # imágenes distintas por inode
MAX_CAND = 5000                               # ficheros extraídos
MAX_TOTAL = 8 << 30                           # presupuesto global (8 GiB)

_fh = None          # fichero del dispositivo (solo lectura)
_tam_dev = 0
_SB = None          # superbloque ext4
_GDT = {}           # cache de descriptores de grupo
_BS = 0             # tamaño de bloque del filesystem
_TABLAS = None      # [(inicio, fin, grupo)] de las tablas de inodes
_INICIOS = []       # inicios de tabla, precacheados para búsqueda binaria
_MAPA = None        # mapping lógico→físico del fichero del journal
_JSB = None         # superbloque del journal
_JCACHE = {"ini": -1, "dat": b""}
_LOG = []


def log(*a):
    s = " ".join(str(x) for x in a)
    print(s, flush=True)
    _LOG.append(s)


# ------------------------------------------------------- lectura del disco
def fs_read(off, n):
    """Lee n bytes del dispositivo. Devuelve bytes o None si está fuera."""
    global _fh, _tam_dev
    if _fh is None:
        _fh = open(_DISPOSITIVO, "rb", buffering=0)   # 'rb' = solo lectura
        _fh.seek(0, os.SEEK_END)
        _tam_dev = _fh.tell()
    if off < 0 or n <= 0:
        return None
    _fh.seek(off)
    data = _fh.read(n)
    if len(data) != n:
        raise OSError("lectura corta en offset %d (%d/%d)" % (off, len(data), n))
    return data


_DISPOSITIVO = None


# ---------------------------------------------------------- ext4: metadatos
def read_superblock():
    """Superbloque ext4 en offset 1024 (con contadores de 64 bits)."""
    global _SB, _BS
    if _SB is not None:
        return _SB
    sb = fs_read(1024, 1024)
    if sb is None or len(sb) < 1024:
        raise RuntimeError("no se pudo leer el superbloque ext4 (offset 1024)")
    magic, = struct.unpack_from("<H", sb, 56)
    if magic != 0xEF53:
        raise RuntimeError("superbloque con mágico incorrecto (¿no es ext4?)")
    incompat = struct.unpack_from("<I", sb, 96)[0]
    compat = struct.unpack_from("<I", sb, 92)[0]
    if not (compat & EXT4_COMPAT_HAS_JOURNAL):
        raise RuntimeError("el filesystem no declara journal interno")
    if incompat & EXT4_INCOMPAT_META_BG:
        raise RuntimeError("ext4 con META_BG no soportado por este minador")
    bloques = struct.unpack_from("<I", sb, 4)[0]
    if incompat & EXT4_INCOMPAT_64BIT:
        # s_blocks_count_hi (offset 336 / 0x150) → discos > 16 TiB
        bloques |= struct.unpack_from("<I", sb, 336)[0] << 32
    d = {
        "inodes_count": struct.unpack_from("<I", sb, 0)[0],
        "blocks_count": bloques,
        "first_data_block": struct.unpack_from("<I", sb, 20)[0],
        "log_block_size": struct.unpack_from("<I", sb, 24)[0],
        "blocks_per_group": struct.unpack_from("<I", sb, 32)[0],
        "inodes_per_group": struct.unpack_from("<I", sb, 40)[0],
        "feature_incompat": incompat,
        "feature_compat": compat,
        "inode_size": struct.unpack_from("<H", sb, 88)[0] or 128,
        "desc_size": struct.unpack_from("<H", sb, 254)[0] or 32,
        "journal_inum": struct.unpack_from("<I", sb, 224)[0],  # s_journal_inum
        "journal_dev": struct.unpack_from("<I", sb, 228)[0],
    }
    if d["log_block_size"] > 6:
        raise ValueError("tamaño de bloque ext4 inválido")
    d["blocksize"] = 1024 << d["log_block_size"]
    if not (1024 <= d["blocksize"] <= 65536) or \
            d["blocks_per_group"] == 0 or d["inodes_per_group"] == 0:
        raise RuntimeError("parámetros del superbloque poco plausibles")
    if bloques * d["blocksize"] > _tam_dev:
        raise OSError("imagen ext4 truncada")
    if not 32 <= d["desc_size"] <= d["blocksize"] or d["inode_size"] > d["blocksize"]:
        raise ValueError("geometría ext4 inválida")
    if d["inode_size"] < 128 or (d["inode_size"] & (d["inode_size"] - 1)):
        raise RuntimeError("inode_size inválido: %d" % d["inode_size"])
    d["inodes_per_block"] = d["blocksize"] // d["inode_size"]
    if not d["journal_inum"]:
        if d["journal_dev"]:
            raise RuntimeError("journal EXTERNO no soportado (s_journal_dev)")
        d["journal_inum"] = 8                  # inode del journal por convención
    _BS = d["blocksize"]
    _SB = d
    return d


def group_desc_inode_table(group):
    """Bloque de inicio de la tabla de inodes de un grupo."""
    if group in _GDT:
        return _GDT[group]
    sb = read_superblock()
    desc_per_block = sb["blocksize"] // sb["desc_size"]
    gdt_block = sb["first_data_block"] + 1 + group // desc_per_block
    gdt_off = (group % desc_per_block) * sb["desc_size"]
    gdt = fs_read(gdt_block * sb["blocksize"] + gdt_off, sb["desc_size"])
    if gdt is None or len(gdt) < 12:
        raise RuntimeError("descriptor de grupo ilegible (grupo %d)" % group)
    lo, = struct.unpack_from("<I", gdt, 8)          # bg_inode_table_lo
    hi = 0
    if sb["feature_incompat"] & EXT4_INCOMPAT_64BIT:
        # bg_inode_table_hi está en el offset 40 del descriptor extendido
        if len(gdt) >= 44:
            hi, = struct.unpack_from("<I", gdt, 40)
    tbl = lo | (hi << 32)
    _GDT[group] = tbl
    return tbl


def read_inode_raw(ino):
    """Inode directamente de su tabla. Devuelve bytes(inode_size) o None."""
    sb = read_superblock()
    group = (ino - 1) // sb["inodes_per_group"]
    idx = (ino - 1) % sb["inodes_per_group"]
    tbl = group_desc_inode_table(group)
    off = tbl * sb["blocksize"] + idx * sb["inode_size"]
    data = fs_read(off, sb["inode_size"])
    if data and len(data) == sb["inode_size"]:
        return data
    return None


def mapa_tablas():
    """[(inicio, fin, grupo)] de TODAS las tablas de inodes, ordenadas."""
    global _TABLAS, _INICIOS
    if _TABLAS is not None:
        return _TABLAS
    sb = read_superblock()
    ngrupos = ((sb["blocks_count"] - sb["first_data_block"]
                + sb["blocks_per_group"] - 1) // sb["blocks_per_group"])
    if ngrupos <= 0 or ngrupos > (1 << 20):
        raise RuntimeError("número de grupos inválido: %d" % ngrupos)
    bytes_tabla = sb["inodes_per_group"] * sb["inode_size"]
    bloques_tabla = max(1, (bytes_tabla + sb["blocksize"] - 1)
                        // sb["blocksize"])
    out = []
    for g in range(ngrupos):
        tbl = group_desc_inode_table(g)
        out.append((tbl, tbl + bloques_tabla, g))
    out.sort()
    _TABLAS = out
    _INICIOS = [t[0] for t in out]
    return out


def grupo_de_bloque(bn):
    """Grupo cuya tabla de inodes contiene el bloque bn, o None."""
    mapa_tablas()                      # asegura la cache
    i = bisect.bisect_right(_INICIOS, bn) - 1
    if i >= 0 and bn < _TABLAS[i][1]:
        return _TABLAS[i][2]
    return None


# ------------------------------------------------------------ inodes ext4
def parse_inode(buf, off, ino, isz, journal=False):
    """Parsea un inode ext4 en buf[off:off+isz]. Devuelve dict o None."""
    if off < 0 or off + isz > len(buf):
        return None
    mode, = struct.unpack_from("<H", buf, off)
    size_lo, = struct.unpack_from("<I", buf, off + 4)
    ctime, mtime, dtime = struct.unpack_from("<III", buf, off + 12)
    links, = struct.unpack_from("<H", buf, off + 26)
    flags, = struct.unpack_from("<I", buf, off + 32)
    size_hi = 0
    if isz >= 112:
        size_hi, = struct.unpack_from("<I", buf, off + 108)   # i_size_high
    size = size_lo | (size_hi << 32)
    if mode == 0 and dtime == 0 and size == 0:
        return None
    return {"ino": ino, "mode": mode, "size": size, "links": links,
            "flags": flags, "dtime": dtime, "ctime": ctime, "mtime": mtime,
            "extents": walk_extents(buf[off+40:off+100], 0, indices=journal) if flags & EXTENTS_FL else []}


def walk_extents(buf, hoff, indices=False, esperado=None):
    """Árbol de extents. Devuelve [(lógico, len, físico, sin_inicializar)]."""
    if hoff + 12 > len(buf):
        return []
    magic, entries, emax, depth, _gen = struct.unpack_from("<HHHHI", buf, hoff)
    if magic != 0xF30A or entries == 0 or entries > emax or depth > 4:
        return []
    if (depth and not indices) or (esperado is not None and depth != esperado):
        return []
    if hoff + 12 + entries * 12 > len(buf):
        return []
    out = []
    for i in range(entries):
        e = hoff + 12 + i * 12
        if e + 12 > len(buf):
            break
        if depth == 0:
            ee_block, ee_len, ee_hi, ee_lo = struct.unpack_from("<IHHI", buf, e)
            phys = (ee_hi << 32) | ee_lo
            uninit = ee_len > 32768
            ln = ee_len - 32768 if uninit else ee_len
            if ln > 0 and phys > 0:
                out.append((ee_block, ln, phys, uninit))
        else:
            # índice intermedio: ei_block, ei_leaf_lo, ei_leaf_hi, ei_unused
            _ei, leaf_lo, leaf_hi, _ = struct.unpack_from("<IIHH", buf, e)
            leaf = leaf_lo | (leaf_hi << 32)
            if leaf <= 0:
                continue
            lbuf = fs_read(leaf * _BS, _BS)
            if lbuf is None:
                continue
            out.extend(walk_extents(lbuf, 0, True, depth - 1))
    return out


def mapa_tradicional(raw):
    """Respaldo: i_block con punteros directos/indirectos (fs sin extents)."""
    ptrs = struct.unpack_from("<15I", raw, 40)
    np = _BS // 4
    pares = []                       # (bloque_lógico, bloque_físico)

    def leer_punteros(fis):
        b = fs_read(fis * _BS, _BS)
        if b is None or len(b) < _BS:
            return None
        return struct.unpack_from("<%dI" % np, b, 0)

    for i in range(12):              # 12 directos
        pares.append((i, ptrs[i]))
    if ptrs[12]:                     # indirecto simple
        arr = leer_punteros(ptrs[12])
        if arr:
            for j, p in enumerate(arr):
                pares.append((12 + j, p))
    if ptrs[13]:                     # indirecto doble
        arr = leer_punteros(ptrs[13])
        if arr:
            base = 12 + np
            for j, p1 in enumerate(arr):
                if not p1:
                    break
                arr2 = leer_punteros(p1)
                if not arr2:
                    break
                for k, p2 in enumerate(arr2):
                    pares.append((base + j * np + k, p2))
    # comprimir en tramos (lógico, longitud, físico)
    runs = []
    for lg, ph in pares:
        if ph == 0:
            continue                 # hueco: el journal no es sparse
        if runs and runs[-1][0] + runs[-1][1] == lg \
                and runs[-1][2] + runs[-1][1] == ph:
            runs[-1][1] += 1
        else:
            runs.append([lg, 1, ph])
    return [(a, b, c) for a, b, c in runs]


def parse_dirents(buf):
    """Bloques de directorio ext4. Devuelve [(nombre_bytes, inode)]."""
    out = []
    tope = _SB["inodes_count"] if _SB else (1 << 24)
    off = 0
    while off + 8 <= len(buf):
        ino, rec_len, name_len, _ft = struct.unpack_from("<IHBB", buf, off)
        if rec_len < 8 or rec_len % 4 or off + rec_len > len(buf):
            break
        if name_len > rec_len - 8 or ino > tope:
            break
        if name_len:
            out.append((buf[off + 8:off + 8 + name_len], ino))
        if rec_len == 0:
            break
        off += rec_len
    return out


# ------------------------------------------------------------- el journal
def mapa_leer(mapping, byte, n):
    """Lee n bytes del FICHERO del journal en su dirección lógica `byte`."""
    out = bytearray()
    while n > 0:
        fb = byte // _BS
        for (ls, ln, phys) in mapping:
            if ls <= fb < ls + ln:
                dentro = byte % _BS
                cuantos = min(n, _BS - dentro, (ls + ln - fb) * _BS - dentro)
                chunk = fs_read((phys + (fb - ls)) * _BS + dentro, cuantos)
                if not chunk:
                    return None
                out += chunk
                byte += len(chunk)
                n -= len(chunk)
                break
        else:
            return None
    return bytes(out)


def jrnl_read(idx):
    """Bloque lógico idx del journal (con lectura anticipada de 64 bloques)."""
    jsb = _JSB
    if idx >= jsb["maxlen"]:
        return None
    jbs = jsb["blocksize"]
    c = _JCACHE
    if c["ini"] >= 0 and c["ini"] <= idx < c["ini"] + len(c["dat"]) // jbs:
        o = (idx - c["ini"]) * jbs
        return c["dat"][o:o + jbs]
    n = min(64, jsb["maxlen"] - idx)
    dat = mapa_leer(_MAPA, idx * jbs, n * jbs)
    if dat is None or len(dat) < jbs:
        c["ini"], c["dat"] = -1, b""
        dat = mapa_leer(_MAPA, idx * jbs, jbs)     # fallback unitario
        return dat
    c["ini"], c["dat"] = idx, dat
    return dat[:jbs]


def localizar_journal():
    """Inode del journal → mapping lógico→físico, validado con mágico JBD2."""
    global _MAPA
    sb = read_superblock()
    ino = sb["journal_inum"]
    raw = read_inode_raw(ino)
    if raw is None:
        raise RuntimeError("no se pudo leer el inode %d del journal" % ino)
    img = parse_inode(raw, 0, ino, sb["inode_size"], journal=True)
    if img is None or not img["size"]:
        raise RuntimeError("inode %d del journal vacío o ilegible" % ino)
    if img["flags"] & EXTENTS_FL:
        exts = img["extents"]
        mapping = [(ls, ln, phys) for (ls, ln, phys, un)
                   in sorted(exts) if not un]
    else:
        mapping = mapa_tradicional(raw)
        if mapping:
            log("  journal sin extents → usando mapa de bloques tradicional")
    if not mapping:
        raise RuntimeError("el inode %d no tiene mapping legible" % ino)
    _MAPA = sorted(mapping)
    # validación: el primer bloque del journal debe llevar el mágico JBD2
    b0 = mapa_leer(_MAPA, 0, _BS)
    if b0 is None or len(b0) < 4 or struct.unpack_from(">I", b0, 0)[0] != JBD2_MAGIC:
        raise RuntimeError("el inode %d no empieza con el mágico JBD2" % ino)
    log("  journal: inode %d, %d extent(s), %.2f GiB, mágico JBD2 OK"
        % (ino, len(mapping), img["size"] / (1 << 30)))
    return _MAPA


def read_jsb():
    """Superbloque del journal (big-endian)."""
    b = mapa_leer(_MAPA, 0, max(_BS, 1024))
    if b is None or struct.unpack_from(">I", b, 0)[0] != JBD2_MAGIC:
        raise RuntimeError("superbloque de journal ilegible")
    if struct.unpack_from(">I", b, 4)[0] not in (SBV1, SBV2):
        raise ValueError("tipo de superbloque JBD2 inválido")
    blocksize, maxlen, first, seq, start = struct.unpack_from(">IIIII", b, 12)
    _compat, incompat, _ro = struct.unpack_from(">III", b, 36)
    if incompat & ~0x1f or _compat or _ro or (incompat & 0x18) == 0x18:
        raise RuntimeError("features JBD2 no soportadas")
    if not 0 < first < maxlen <= max(ls + ln for ls, ln, _ in _MAPA):
        raise RuntimeError("campos del journal implausibles")
    if blocksize != _BS:
        raise RuntimeError("blocksize del journal (%d) != blocksize del fs (%d): "
                           "combinación no soportada" % (blocksize, _BS))
    if incompat & (INC_CSUM_V2 | INC_CSUM_V3):
        if b[80] != 4 or not checksum_valido(b[:1024], 252, 0xffffffff):
            raise RuntimeError("checksum del superbloque JBD2 inválido")
    feats = []
    if incompat & INC_REVOKE:
        feats.append("REVOKE")
    if incompat & INC_64BIT:
        feats.append("64BIT")
    if incompat & INC_CSUM_V2:
        feats.append("CSUM_V2")
    if incompat & INC_CSUM_V3:
        feats.append("CSUM_V3")
    log("  journal sb: blocksize=%d maxlen=%d first=%d seq=%d start=%d"
        % (blocksize, maxlen, first, seq, start))
    log("  incompat=0x%x%s" % (incompat, (" [" + " ".join(feats) + "]") if feats else ""))
    return {"blocksize": blocksize, "maxlen": maxlen, "first": first,
            "seq": seq, "start": start, "incompat": incompat, "uuid": b[48:64],
            "seed": crc32c(0xffffffff, b[48:64])}


def parse_tag(b, p, tsz):
    """Tag de descriptor. Devuelve (bloque_físico, flags)."""
    bn, = struct.unpack_from(">I", b, p)
    if _JSB["incompat"] & INC_64BIT:
        bn |= struct.unpack_from(">I", b, p + 8)[0] << 32
    if tsz == 16:
        fl, = struct.unpack_from(">I", b, p + 4)
    else:
        fl, = struct.unpack_from(">H", b, p + 6)
    return bn, fl


def parse_descriptor_tags(b, tsz, bc, checksums=None):
    """Parsea tags incluyendo el UUID opcional de 16 B.

    JBD2_FLAG_SAME_UUID controla un campo variable que no forma parte del
    struct del tag. Ignorarlo desplaza todos los tags posteriores.
    """
    limite = len(b) - (4 if _JSB["incompat"] & (INC_CSUM_V2 | INC_CSUM_V3) else 0)
    p, tags = 12, []
    while p + tsz <= limite:
        bn, fl = parse_tag(b, p, tsz)
        if bn >= bc or (fl & ~0x0F):
            return ([], False)
        if checksums is not None:
            checksums.append(struct.unpack_from(">I", b, p+12)[0] if tsz == 16
                             else struct.unpack_from(">H", b, p+4)[0])
        p += tsz
        if not (fl & 2):               # !JBD2_FLAG_SAME_UUID
            if p + 16 > limite:
                return ([], False)
            p += 16
        tags.append((bn, fl))
        if fl & LAST_TAG:
            return (tags, True)
    return ([], False)


def avanzar_log(idx, n=1):
    """Avanza dentro del anillo del journal, saltando su superbloque."""
    span = _JSB["maxlen"] - _JSB["first"]
    return _JSB["first"] + ((idx - _JSB["first"] + n) % span)


def choose_tsj():
    flags = _JSB["incompat"]
    if flags & INC_CSUM_V3:
        return 16
    return 8 + (4 if flags & INC_64BIT else 0) + (2 if flags & INC_CSUM_V2 else 0)


def crc32c(seed, data):
    for byte in data:
        seed = CRC_TABLE[(seed ^ byte) & 255] ^ (seed >> 8)
    return seed


def crc_entry(value):
    for _ in range(8):
        value = (value >> 1) ^ (0x82f63b78 if value & 1 else 0)
    return value


CRC_TABLE = tuple(map(crc_entry, range(256)))


def checksum_valido(block, offset, seed):
    expected, = struct.unpack_from(">I", block, offset)
    return expected == crc32c(seed, block[:offset] + bytes(4) + block[offset+4:])


# ------------------------------------------------- validación de imágenes
def validar_imagen(img, buf, slot):
    """Valida estrictamente una imagen de inode dentro de su bloque."""
    if img is None:
        return None
    mode = img["mode"]
    if (mode & 0xF000) not in (0x8000, 0x4000):        # regular o directorio
        return None
    if (mode & 0x0FFF) > 0o7777:
        return None
    if not (0 < img["size"] <= MAX_TAM):
        return None
    futuro = int(time.time()) + 2 * 31536000           # margen de reloj
    for ts in (img["ctime"], img["mtime"]):
        if not (TS_MIN <= ts <= futuro):
            return None
    if img["dtime"] and not (TS_MIN <= img["dtime"] <= futuro):
        return None
    if img["links"] == 0 and not img["dtime"]:
        return None
    if not (img["flags"] & EXTENTS_FL):
        return None
    if slot + 48 > len(buf):
        return None
    depth, = struct.unpack_from("<H", buf, slot + 46)
    if depth != 0:                                       # solo hoja directa
        return None
    exts = img["extents"]
    if not exts:
        return None
    bc = _SB["blocks_count"]
    if any(p <= 0 or p + _length > bc for (_, _length, p, _) in exts):
        return None
    end = 0
    for logical, length, _, _ in exts:
        if logical < end:
            return None
        end = logical + length
    return img


# ------------------------------------------------------- reconstrucción
def reconstruir(img):
    """Reconstruye el contenido del inode a partir de sus extents."""
    # Respeta ee_block: los ficheros sparse y los extents no contiguos no se
    # pueden reconstruir concatenando sin más.
    stream = bytearray(img["size"])
    for (ls, ln, phys, uninit) in sorted(img["extents"]):
        inicio = ls * _BS
        if inicio >= img["size"]:
            continue
        cuantos = min(ln * _BS, img["size"] - inicio)
        if uninit:
            continue
        else:
            chunk = fs_read(phys * _BS, cuantos)
            if chunk is None:
                continue
            stream[inicio:inicio + len(chunk)] = chunk
    return bytes(stream)


def kdbx_header(data):
    """Devuelve (major, fin) para una cabecera KDBX plausible, o (None,None)."""
    if len(data) < 16 or data[:8] != KDBX:
        return (None, None)
    _minor, major = struct.unpack_from("<HH", data, 8)
    if major not in (2, 3, 4):
        return (None, None)
    ancho = 4 if major >= 4 else 2
    fmt = "<I" if ancho == 4 else "<H"
    pos, campos = 12, {}
    while pos + 1 + ancho <= len(data):
        t = data[pos]
        ln = struct.unpack_from(fmt, data, pos + 1)[0]
        inicio = pos + 1 + ancho
        if ln > (1 << 20) or inicio + ln > len(data):
            return (None, None)
        campos.setdefault(t, []).append(data[inicio:inicio + ln])
        pos = inicio + ln
        if t == 0:
            req = {2, 3, 4, 7, 11} if major >= 4 else \
                  {2, 3, 4, 5, 6, 7, 8, 9, 10}
            if not req.issubset(campos):
                return (None, None)
            if len(campos[2][0]) != 16 or len(campos[3][0]) != 4 \
                    or len(campos[4][0]) != 32:
                return (None, None)
            return (major, pos)
    return (None, None)


def kdbx_fin(data):
    """(estado, fin) estructural. La apertura con contraseña es la prueba real."""
    major, fin = kdbx_header(data)
    if major is None:
        return (None, None)
    # Aquí el tamaño proviene del inode, no de carving. KDBX 2/3 cifra el
    # HashedBlockStream y no permite hallar su terminador sin la clave.
    if major < 4:
        return ("kdbx3-tamano-inode", len(data))
    if len(data) < fin + 32:
        return ("parcial", fin)
    if hashlib.sha256(data[:fin]).digest() != data[fin:fin + 32]:
        return (None, None)                       # firma falsa
    p = fin + (64 if major >= 4 else 32)
    while True:
        if p + 36 > len(data):
            return ("cortado", p)
        blen = struct.unpack_from("<I", data, p + 32)[0]
        if blen == 0:
            return ("completo", p + 36)
        if blen > MAX_BLOQUE:
            return ("cortado", p)
        p += 36 + blen


def clasificar(data):
    """Devuelve solo candidatos KDBX; la herramienta no extrae otros tipos."""
    if not data:
        return (None, None)
    if data[:8] == KDBX:
        est, fin = kdbx_fin(data)
        if est == "completo":
            return ("kdbx4-ESTRUCTURA-COMPLETA", "kdbx")
        if est == "kdbx3-tamano-inode":
            return ("kdbx3-CANDIDATO-TAMANO-INODE", "kdbx")
        if est is not None:
            return ("kdbx-cabecera", "kdbx")
    return (None, None)


def dirents_kdbx(cb):
    """(nombre, inode) de los .kdbx que aparezcan en un bloque de directorio."""
    if b".kdbx" not in cb.lower():                # pre-filtro barato
        return []
    try:
        ents = parse_dirents(cb)
    except Exception:
        return []
    out = []
    for name, ino in ents:
        if not name or name in (b".", b"..") or not name.lower().endswith(b".kdbx"):
            continue
        if not (1 <= ino <= _SB["inodes_count"]):
            continue
        out.append((name.decode("utf-8", "replace"), ino))
    return out


# --------------------------------------------------------------- minado
def transaccion(seq, registros, tsz):
    """Devuelve los bloques históricos utilizables y su commit, o None."""
    flags_journal = _JSB["incompat"]
    con_crc = flags_journal & (INC_CSUM_V2 | INC_CSUM_V3)
    seed = _JSB["seed"]
    seq_seed = crc32c(seed, struct.pack(">I", seq))
    mask = 0xffffffff if flags_journal & INC_CSUM_V3 else 0xffff
    datos, revocados, siguientes = [], set(), {}
    commit = None
    for idx, kind in registros:
        block = jrnl_read(idx)
        offset = 16 if kind == COMMIT else len(block) - 4
        if con_crc and not checksum_valido(block, offset, seed):
            return None
        if kind == COMMIT:
            if commit is not None:
                return None
            commit = idx
            continue
        pos = avanzar_log(idx)
        if kind == REVOKE:
            ancho = 8 if flags_journal & INC_64BIT else 4
            fin, = struct.unpack_from(">I", block, 12)
            limite = len(block) - (4 if con_crc else 0)
            if not 16 <= fin <= limite or (fin - 16) % ancho:
                return None
            revocados.update(int.from_bytes(block[i:i + ancho], "big")
                             for i in range(16, fin, ancho))
        else:
            checksums = []
            tags, ok = parse_descriptor_tags(block, tsz, _SB["blocks_count"], checksums)
            if not ok:
                return None
            for (bn, flags), expected in zip(tags, checksums):
                cb = jrnl_read(pos)
                if cb is None:
                    raise OSError("datos del journal ilegibles")
                if con_crc and (crc32c(seq_seed, cb) & mask) != expected:
                    return None
                if not flags & 4:
                    datos.append((bn, flags, pos))
                pos = avanzar_log(pos)
        siguientes[idx] = pos

    starts = set(siguientes) - set(siguientes.values())
    if commit is None or len(starts) != 1:
        return None
    pos = starts.pop()
    while pos in siguientes:
        pos = siguientes.pop(pos)
    if siguientes or pos != commit:
        return None
    return commit, [item for item in datos if item[0] not in revocados]


def minar(tsz):
    """Recorre las transacciones. Devuelve (dents, imgs, stats, ventana)."""
    dents = {}        # ino -> [(nombre, seq)]
    imgs = {}         # ino -> {firma: (seq, bloque, slot, img)}
    st = {"txn": 0, "desc": 0, "txn_descartadas": 0, "blk": 0,
          "commit": 0, "revoke": 0, "tabla": 0, "otros": 0}
    ventana = [None, None]
    # Agrupar los registros históricos, incluso tras un desmontaje limpio.
    # Las imágenes solo se publican tras verificar la cadena física hasta commit.
    grupos = {}
    for idx in range(_JSB["first"], _JSB["maxlen"]):
        block = jrnl_read(idx)
        if block is None:
            raise OSError("bloque del journal ilegible: %d" % idx)
        magic, kind, seq = struct.unpack_from(">III", block)
        if magic == JBD2_MAGIC and kind in (DESC, COMMIT, REVOKE):
            grupos.setdefault(seq, []).append((idx, kind))

    for seq, registros in grupos.items():
        resultado = transaccion(seq, registros, tsz)
        if resultado is None:
            st["txn_descartadas"] += 1
            continue
        commit, datos = resultado
        st["desc"] += sum(kind == DESC for _, kind in registros)
        st["revoke"] += sum(kind == REVOKE for _, kind in registros)
        st["txn"] += 1
        st["commit"] += 1
        sec, = struct.unpack_from(">Q", jrnl_read(commit), 48)
        if TS_MIN <= sec <= time.time() + 2 * 31536000:
            ventana = [min(ventana[0] or sec, sec), max(ventana[1] or sec, sec)]
        for bn, flags, pos in datos:
            cb = jrnl_read(pos)
            if flags & 1:
                cb = struct.pack(">I", JBD2_MAGIC) + cb[4:]
            st["blk"] += 1
            procesar_bloque(cb, bn, seq, dents, imgs, st)
    return dents, imgs, st, ventana


def procesar_bloque(cb, bn, seq, dents, imgs, st):
    """Un bloque de datos del journal: dirents .kdbx y/o tabla de inodes."""
    for (nm, ino) in dirents_kdbx(cb):
        dents.setdefault(ino, []).append((nm, seq))
    g = grupo_de_bloque(bn)
    if g is None:
        return
    sb = _SB
    tbl = group_desc_inode_table(g)
    ipb, isz, ipg = sb["inodes_per_block"], sb["inode_size"], sb["inodes_per_group"]
    base = (bn - tbl) * ipb
    st["tabla"] += 1
    for i in range(ipb):
        ino = g * ipg + base + i + 1
        img = parse_inode(cb, i * isz, ino, isz)
        if img is None:
            continue
        img = validar_imagen(img, cb, i * isz)
        if img is None:
            continue
        firmas = imgs.setdefault(ino, {})
        if len(firmas) >= MAX_IMG_INO:
            continue
        firma = (img["size"], img["ctime"], img["mtime"], tuple(img["extents"]))
        firmas.setdefault(firma, (seq, bn, i * isz, img))


# ------------------------------------------------------------ informes
def guardar(nombre_base, data, ext, vistos, csv_sha):
    """Escribe un candidato (dedupe interno + contra kdbx.csv). Devuelve ruta."""
    global _num_cand, _escritos
    if _num_cand >= MAX_CAND:
        return None, "límite de candidatos alcanzado"
    if _escritos + len(data) > MAX_TOTAL:
        return None, "presupuesto de escritura agotado"
    sha = hashlib.sha256(data).hexdigest()
    if sha in csv_sha:
        return None, "duplicado del carver (kdbx.csv)"
    clave = sha
    if clave in vistos:
        return None, "duplicado interno"
    vistos.add(clave)
    nombre = "%s.%s" % (nombre_base, ext)
    ruta = os.path.join(_CAND, nombre)
    n = 1
    while os.path.exists(ruta):
        nombre = "%s_%d.%s" % (nombre_base, n, ext)
        ruta = os.path.join(_CAND, nombre)
        n += 1
    with open(ruta + ".parcial", "xb") as f:
        f.write(data)
    os.replace(ruta + ".parcial", ruta)
    _num_cand += 1
    _escritos += len(data)
    return ruta, "%d bytes" % len(data)


_CAND = None
_num_cand = 0
_escritos = 0


def reiniciar():
    """Descarta el estado global (pruebas, reejecuciones en el mismo proceso)."""
    global _fh, _tam_dev, _SB, _GDT, _BS, _TABLAS, _INICIOS, _MAPA, _JSB
    global _num_cand, _escritos, _DISPOSITIVO
    if _fh is not None:
        try:
            _fh.close()
        except OSError:
            pass
    _fh = None
    _tam_dev = 0
    _SB = None
    _GDT = {}
    _BS = 0
    _TABLAS = None
    _INICIOS = []
    _MAPA = None
    _JSB = None
    _JCACHE["ini"], _JCACHE["dat"] = -1, b""
    _num_cand = _escritos = 0
    _DISPOSITIVO = None
    _LOG.clear()


def main(argv=None, preparada=False):
    global _DISPOSITIVO, _CAND, _num_cand, _escritos, _MAPA, _JSB
    ap = argparse.ArgumentParser(
        description="Minador del journal ext4 — SOLO LECTURA")
    ap.add_argument("--dispositivo", required=True,
                    help="dispositivo crudo o imagen (p. ej. /dev/sdb2)")
    ap.add_argument("--salida", required=True,
                    help="directorio de resultados (único destino de escritura)")
    args = ap.parse_args(argv)
    if not os.path.exists(args.dispositivo):
        log("ERROR: no existe %s" % args.dispositivo)
        return 1

    if not preparada:
        from destino import preparar
        args.dispositivo = os.path.realpath(args.dispositivo)
        preparar(args.dispositivo, args.salida)
        args.salida = "."
    _DISPOSITIVO = args.dispositivo
    _CAND = os.path.join(args.salida, "candidatos")
    os.makedirs(_CAND, exist_ok=True)

    log("=== Minador de journal ext4 (JBD2) %s ==="
        % datetime.datetime.now().strftime("%F %T"))
    log("  dispositivo: %s (solo lectura)" % args.dispositivo)
    log("  salida     : %s" % args.salida)

    sb = read_superblock()
    log("  ext4: blocksize=%d bloques=%d inodos=%d grupos≈%d inode_size=%d"
        % (sb["blocksize"], sb["blocks_count"], sb["inodes_count"],
           len(mapa_tablas()), sb["inode_size"]))

    _MAPA = localizar_journal()
    _JSB = read_jsb()
    tsz = choose_tsj()

    t0 = time.time()
    dents, imgs, st, ventana = minar(tsz)
    log("  transacciones=%d descriptores=%d transacciones_descartadas=%d bloques=%d revoke=%d"
        % (st["txn"], st["desc"], st["txn_descartadas"], st["blk"], st["revoke"]))
    log("  bloques de tabla de inodes vistos: %d" % st["tabla"])
    log("  dirents .kdbx descubiertos: %d (inodos: %d)"
        % (sum(len(v) for v in dents.values()), len(dents)))
    log("  imágenes de inode válidas: %d inodo(s), %d imagen(es)"
        % (len(imgs), sum(len(v) for v in imgs.values())))
    if ventana[0]:
        def fmt(s):
            return datetime.datetime.fromtimestamp(s).strftime("%F %T")
        log("  ventana del journal: %s .. %s" % (fmt(ventana[0]), fmt(ventana[1])))

    # ------------------------------------------------- reconstrucción
    log("\n=== Reconstrucción de candidatos ===")
    vistos, csv_sha = set(), set()
    csv_path = os.path.join(args.salida, "kdbx.csv")
    if os.path.exists(csv_path):                     # dedupe con el carver
        try:
            import csv as _csv
            with open(csv_path, newline="") as f:
                lector = _csv.reader(f)
                cabecera = next(lector, None) or []
                col = next((i for i, nombre in enumerate(cabecera)
                            if nombre.strip().lower().startswith("sha256")),
                           None)
                if col is not None:
                    for fila in lector:
                        if len(fila) <= col:
                            continue
                        sha = fila[col].strip().lower()
                        if len(sha) == 64 and all(c in "0123456789abcdef"
                                                  for c in sha):
                            csv_sha.add(sha)
            log("  cruzando con %d sha256 de kdbx.csv" % len(csv_sha))
        except (OSError, ValueError, UnicodeDecodeError):
            log("  AVISO: kdbx.csv ilegible; no se cruzan duplicados")

    informe = []
    nom_por_ino = {}
    for ino, lista in dents.items():
        nom_por_ino[ino] = sorted({nm for (nm, _s) in lista})

    # inodos descubiertos por dirent que hoy siguen vivos en la tabla
    for ino in sorted(dents):
        raw = read_inode_raw(ino)
        img = parse_inode(raw, 0, ino, sb["inode_size"]) if raw else None
        if img and validar_imagen(img, raw or b"", 0):
            firmas = imgs.setdefault(ino, {})
            if len(firmas) < MAX_IMG_INO:
                firma = (img["size"], img["ctime"], img["mtime"],
                         tuple(img["extents"]))
                firmas.setdefault(firma, (0, 0, 0, img))

    # orden: primero los inodos con nombre .kdbx descubierto
    orden = sorted(imgs, key=lambda i: (i not in nom_por_ino, i))
    for ino in orden:
        firmas = imgs[ino]
        nombres = nom_por_ino.get(ino)
        etiqueta = nombres[0] if nombres else None
        if not firmas:
            informe.append("inode %d (%s): sin imágenes en el journal"
                           % (ino, etiqueta or "?"))
            continue
        vistas = sorted(firmas.items(), key=lambda x: -x[1][0])[:MAX_IMG_INO]
        if etiqueta:
            informe.append("inode %d (%s): %d imagen(es) candidata(s)"
                           % (ino, etiqueta, len(vistas)))
        for (firma, (seq, bn, slot, img)) in vistas:
            if (img["mode"] & 0xF000) != 0x8000:
                continue
            logical, _, physical, unwritten = img["extents"][0]
            if logical or unwritten or fs_read(physical * _BS, 8) != KDBX:
                continue
            data = reconstruir(img)
            if not data:
                continue
            tipo, ext = clasificar(data)
            if not tipo:
                continue
            # Para KDBX4 cortamos en el fin estructural. Para KDBX3 el tamaño
            # exacto ya procede del inode.
            if tipo.startswith("kdbx"):
                _est, fin = kdbx_fin(data)
                data = data[:fin] if _est == "completo" else data
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", etiqueta) if etiqueta else ""
            base = ("%s_ino%d_seq%s" % (safe, ino, seq)) if safe else \
                   ("ino%d_seq%s" % (ino, seq))
            ruta, nota = guardar(base, data, ext, vistos, csv_sha)
            if ruta:
                informe.append("  %s inode %d seq=%s [%s] → %s (%s)"
                               % (tipo, ino, seq, origen_txt(seq, bn),
                                  os.path.basename(ruta), nota))
            else:
                informe.append("  %s inode %d seq=%s omitido: %s"
                               % (tipo, ino, seq, nota))

    for ino in sorted(dents):
        if ino not in imgs:
            informe.append("inode %d (%s): sin imágenes (inode actual ilegible "
                           "o reutilizado)" % (ino, nom_por_ino[ino][0]))

    # ---------------------------------------------------------- salidas
    with open(os.path.join(args.salida, "dirents_kdbx.txt"), "w") as f:
        for ino in sorted(dents):
            for (nm, seq) in dents[ino]:
                f.write("%d\t%s\tseq=%s\n"
                        % (ino, nm, seq if seq is not None else "?"))
    with open(os.path.join(args.salida, "informe.txt"), "w") as f:
        f.write("Minador de journal ext4 — %s\n"
                % datetime.datetime.now().strftime("%F %T"))
        f.write("dispositivo: %s\n\n" % args.dispositivo)
        f.write("ext4: blocksize=%d bloques=%d inodos=%d\n"
                % (sb["blocksize"], sb["blocks_count"], sb["inodes_count"]))
        f.write("journal: inode=%d blocksize=%d maxlen=%d first=%d "
                "incompat=0x%x tag=%d B\n\n"
                % (sb["journal_inum"], _JSB["blocksize"], _JSB["maxlen"],
                   _JSB["first"], _JSB["incompat"], tsz))
        f.write("estadísticas: %s\n\n" % ", ".join("%s=%d" % kv for kv in st.items()))
        f.write("dirents .kdbx descubiertos:\n")
        if dents:
            for ino in sorted(dents):
                noms = ", ".join(sorted({n for (n, _s) in dents[ino]}))
                f.write("  inode %d: %s\n" % (ino, noms))
        else:
            f.write("  (ninguno)\n")
        f.write("\ncandidatos extraídos (%d, %.2f GiB):\n"
                % (_num_cand, _escritos / (1 << 30)))
        f.write("\n".join("  " + l for l in informe) + "\n")
        f.write("\nlog:\n" + "\n".join(_LOG) + "\n")
    log("\n  informe      → %s/informe.txt" % args.salida)
    log("  dirents      → %s/dirents_kdbx.txt" % args.salida)
    log("  candidatos   → %s (%d ficheros, %.2f GiB)"
        % (_CAND, _num_cand, _escritos / (1 << 30)))
    log("=== Fin minador del journal (%.0f s) ===" % (time.time() - t0))
    if not preparada and os.path.exists("INCOMPLETA"):
        os.unlink("INCOMPLETA")
    return 0


def origen_txt(seq, bn):
    # bn == 0 → imagen de la tabla viva actual (no viene del journal)
    return "journal seq=%s blk=%d" % (seq, bn) if bn else "tabla actual"


if __name__ == "__main__":
    sys.exit(main())
