#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Carving de bases KeePass (.kdbx) en el volcado — SOLO LECTURA de la copia.

Carver genérico para volcados creados por este proyecto:

  firma (8)   = 03 D9 A2 9A 67 FB 4B B5
  KDBX4       = firma + ver(4) + TLVs [tipo1][len4][val] hasta tipo 0
                + SHA256(cabecera, 32) + HMAC-SHA256(32)
                + bloques [HMAC(32)][len(4)][datos] ... terminador len=0
  KDBX3       = firma + ver(4) + TLVs [tipo1][len2][val] hasta tipo 0
                + payload cifrado (el final no es visible sin clave/metadatos)

La cabecera y el recorrido del stream los resuelve `kdbx_info`, el mismo
parser que usan el carver de disco y la herramienta de inspección.

Valida la cabecera con SHA-256 real (descarta firmas falsas), camina el
stream de bloques hasta el terminador y clasifica:

  ESTRUCTURA COMPLETA → KDBX4 con terminador; todavía hay que abrirlo
  KDBX3 CANDIDATO     → cabecera plausible, longitud desconocida
  CABECERA OK    → cabecera válida pero stream cortado (¿página parcial?)
  FALSA          → la firma no corresponde a un KDBX válido

Solo guarda los que tienen cabecera válida, para no generar basura.
"""
import argparse
import csv
import hashlib
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kdbx_info  # noqa: E402
from comun import Volcado, find_offsets  # noqa: E402

KDBX = kdbx_info.SIGNATURA
MAX_STREAM = kdbx_info.MAX_STREAM     # 128 MiB máx. por base (KDBX grandes son raros)


def log(*a):
    print(*a, flush=True)


def inspeccionar(dump, off):
    """Valida la ocurrencia en `off`.

    Devuelve (estado, version, longitud) o None si no es KDBX. `longitud` es
    el tamaño exacto del candidato desde `off` cuando se conoce; nunca es un
    offset absoluto del volcado.
    """
    head = dump.read(off, kdbx_info.MAX_CABECERA)
    if len(head) < 16 or head[:8] != KDBX:
        return None
    minor, major = struct.unpack_from("<HH", head, 8)
    if major not in (3, 4) or minor > 9:
        return None
    ver = "v%d.%d" % (major, minor)

    fin = None
    try:
        cab = kdbx_info.cabecera(head)
        fin = cab["fin"]
    except kdbx_info.CabeceraInvalida:
        # sin terminador TLV la cabecera está cortada; con terminador y campos
        # imposibles la firma era casual
        fin, _campos = kdbx_info.leer_tlvs(head, 12, major)
        if fin is None:
            return kdbx_info.ESTADO_PARCIAL, ver, None
        return kdbx_info.ESTADO_FALSA_CAMPOS, ver, None

    if major < 4:
        return (kdbx_info.ESTADO_KDBX3, ver,
                min(max(0, dump.size - off), MAX_STREAM))

    if len(head) < fin + 32:
        # cortada antes del SHA-256: no se puede validar
        return kdbx_info.ESTADO_PARCIAL, ver, fin
    if hashlib.sha256(head[:fin]).digest() != head[fin:fin + 32]:
        return kdbx_info.ESTADO_FALSA_SHA, ver, None

    # ---- caminar el stream HMAC hasta el terminador
    # bloque = HMAC(32) + len(4) + datos  →  cabecera de 36 B
    p = fin + 64
    while True:
        blk = dump.read(off + p, 36)
        if len(blk) < 36:
            return (kdbx_info.ESTADO_CORTADO, ver,
                    min(p + len(blk), max(0, dump.size - off)))
        blen = struct.unpack_from("<I", blk, 32)[0]
        if blen == 0:
            return kdbx_info.ESTADO_COMPLETA, ver, p + 36
        if blen > kdbx_info.MAX_BLOQUE:
            # longitud imposible → stream corrupto a partir de aquí
            return kdbx_info.ESTADO_CORRUPTO, ver, p
        p += 36 + blen
        if p > MAX_STREAM:
            return kdbx_info.ESTADO_GRANDE, ver, None


def extraer(dump, off, tam=None):
    """Extrae [off, off+tam) del volcado.

    `tam` es una longitud relativa a `off`, la misma que devuelve
    `inspeccionar`. Si no se conoce el final se copia hasta el presupuesto.
    """
    if tam is None:
        res = inspeccionar(dump, off)
        tam = res[2] if res and res[2] else MAX_STREAM
    return dump.read(off, tam)


def describir_candidato(data):
    """Una línea con cifrado, compresión y KDF del candidato, o ''."""
    info = kdbx_info.analizar(data)
    det = info.get("info")
    if not det:
        return ""
    partes = [det["cifrado"], det["compresion"]]
    kdf = det.get("kdf")
    if kdf:
        extra = ", ".join("%s=%s" % (k, v) for k, v in kdf.items()
                          if k != "nombre")
        partes.append("%s%s" % (kdf["nombre"], " (%s)" % extra if extra else ""))
    return " · ".join(partes)


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description="Carving de .kdbx (solo lectura)")
    ap.add_argument("--volcado", required=True, help="dir con mapa.json")
    ap.add_argument("--out", default=None, help="dir de salida")
    ap.add_argument("--todos", action="store_true",
                    help="guardar también cabeceras incompletas")
    args = ap.parse_args()

    outdir = args.out or os.path.join(args.volcado, "kdbx")
    os.makedirs(outdir, exist_ok=True)
    dump = Volcado(args.volcado)

    log(f"=== Carving KeePass (.kdbx) {time.strftime('%F %T')} ===")
    log(f"  volcado: {dump.size / 2**30:.2f} GiB")

    csv_path = os.path.join(outdir, "kdbx.csv")
    completos = incompletos = falsos = 0
    vistos = set()
    cont = 0

    with open(csv_path, "w", newline="") as cf:
        w = csv.writer(cf)
        w.writerow(["archivo", "version", "bytes", "estado", "offset_dump",
                    "phys", "sha256"])

        for off in find_offsets(dump, KDBX):
            try:
                res = inspeccionar(dump, off)
            except Exception:
                continue
            if res is None:
                continue
            estado, ver, tam = res
            if estado.startswith("FALSA"):
                falsos += 1
                continue

            es_completo = estado == kdbx_info.ESTADO_COMPLETA
            es_kdbx3 = estado.startswith("KDBX3 CANDIDATO")
            if not es_completo and not es_kdbx3 and not args.todos:
                incompletos += 1
                continue

            data = extraer(dump, off, tam)
            if len(data) < 44:
                continue
            h = hashlib.sha256(data).hexdigest()
            if h in vistos:                 # deduplicar
                continue
            vistos.add(h)

            cont += 1
            pref = "kdbx_estructura" if es_completo else \
                   "kdbx3_longitud_desconocida" if es_kdbx3 else "kdbx_parcial"
            nombre = f"{pref}_{cont:03d}_{ver.replace('.', '')}.kdbx"
            with open(os.path.join(outdir, nombre), "wb") as f:
                f.write(data)

            if es_completo:
                completos += 1
            else:
                incompletos += 1
            phys = dump.phys(off)
            w.writerow([nombre, ver, len(data), estado, off,
                        hex(phys) if phys is not None else "", h])

            if es_completo:
                detalle = describir_candidato(data)
                log(f"  ✅ {nombre}  {len(data)} B  {estado}  "
                    f"phys={hex(phys) if phys else '?'}")
                if detalle:
                    log(f"     {detalle}")

    dump.close()
    log("=== Fin .kdbx ===")
    log(f"  ✅ KDBX4 con estructura completa: {completos}")
    log(f"  ⚠  cabeceras válidas / streams cortados: {incompletos}")
    log(f"  ❌ firmas falsas descartadas: {falsos}")
    log(f"  índice: {csv_path}")
    if completos:
        log("  → Confirme cada candidato abriéndolo con KeePassXC.")
    if incompletos and not args.todos:
        log("  → Use --todos para guardar también los candidatos incompletos.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
