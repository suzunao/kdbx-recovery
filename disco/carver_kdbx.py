#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Carver genérico de bases KeePass (.kdbx) sobre un dispositivo crudo o imagen.

Busca la firma  03 D9 A2 9A 67 FB 4B B5  en TODO el dispositivo y valida
CADA ocurrencia antes de guardar nada:

  1. Cabecera TLV: KDBX 3 usa longitudes de 2 B; KDBX 4 usa 4 B.
  2. En KDBX 4 valida sha256(cabecera) y recorre el stream HMAC.
  3. En KDBX 3 valida la estructura, pero no inventa un final: el stream
     posterior está cifrado y su longitud no puede deducirse por carving.

Clasificación (columna "estado" de kdbx.csv):

  KDBX4 ESTRUCTURA COMPLETA    stream con terminador; aún debe abrirse
  KDBX3 CANDIDATO              cabecera plausible; longitud desconocida
  CABECERA OK, STREAM CORTADO  cabecera válida pero el stream se corta
  FALSA (sha256 no coincide)   no era un KDBX real → nunca se guarda
  CABECERA PARCIAL             TLV no parseable → solo se guarda con --todos

SOLO LECTURA del dispositivo: se abre en modo 'rb' (imposible escribir).
Lo único que se escribe es en --salida:
  --salida/kdbx.csv        índice de todo lo encontrado
  --salida/candidatos/     archivos recuperados

Uso:
  sudo python3 carver_kdbx.py --dispositivo /dev/sdb2 --salida /ruta/salida
  python3 carver_kdbx.py --dispositivo imagen.img --salida ./out --todos
"""
import argparse
import csv
import datetime
import hashlib
import os
import struct
import sys
import time

# firma KDBX 2.x / 3.x / 4.x
KDBX = bytes([0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5])
MAX_CABECERA = 1 << 20        # ventana máxima de la cabecera TLV (1 MiB)
MAX_BLOQUE = 64 << 20         # defensa contra longitudes corruptas
MAX_STREAM = 128 << 20        # presupuesto por candidato (configurable)
CHUNK = 64 << 20              # trozo de escaneo (64 MiB)


def log(*a):
    print(*a, flush=True)


# ------------------------------------------------------------ solo lectura
class Lector:
    """Lector de solo lectura ('rb') con tamaño conocido. Nunca escribe."""

    def __init__(self, ruta):
        self.ruta = ruta
        self.fh = open(ruta, "rb", buffering=0)   # 'rb' = solo lectura
        self.fh.seek(0, os.SEEK_END)
        self.tam = self.fh.tell()

    def read(self, off, n):
        """Lee n bytes desde off; devuelve b'' si está fuera de rango."""
        if off < 0 or off >= self.tam or n <= 0:
            return b""
        self.fh.seek(off)
        return self.fh.read(min(n, self.tam - off))

    def close(self):
        try:
            self.fh.close()
        except Exception:
            pass


# --------------------------------------------------------------- parsers
def recorrer_tlvs(head, major, pos=12):
    """Recorre la cabecera TLV. Devuelve (fin, avance, campos).

    fin    → offset tras EndOfHeader (tipo 0), o None si no se pudo parsear
    avance → último byte consecutivo parseado (para extraer lo parcial)
    """
    avance, campos = pos, {}
    ancho = 4 if major >= 4 else 2
    while pos + 1 + ancho <= len(head):
        t = head[pos]
        fmt = "<I" if ancho == 4 else "<H"
        ln = struct.unpack_from(fmt, head, pos + 1)[0]
        inicio = pos + 1 + ancho
        if ln > (1 << 20) or inicio + ln > len(head):
            break                     # basura o archivo cortado aquí
        campos.setdefault(t, []).append(head[inicio:inicio + ln])
        pos = inicio + ln
        avance = pos
        if t == 0:                    # EndOfHeader
            return pos, avance, campos
    return None, avance, campos


def cabecera_plausible(major, campos):
    """Comprobaciones baratas que reducen falsos positivos sin contraseña."""
    if major not in (2, 3, 4):
        return False
    requeridos = {2, 3, 4, 7}
    if major >= 4:
        requeridos.add(11)             # KdfParameters
    else:
        requeridos.update({5, 6, 8, 9, 10})
    if not requeridos.issubset(campos):
        return False
    if len(campos[2][0]) != 16 or len(campos[3][0]) != 4:
        return False
    if len(campos[4][0]) != 32:
        return False
    return True


def inspeccionar(le, off, max_stream=MAX_STREAM, max_bloque=MAX_BLOQUE):
    """Valida la ocurrencia en `off`. Devuelve (estado, versión, bytes) o None.

    bytes = longitud exacta a extraer; None si no se conoce (o no procede).
    """
    head = le.read(off, MAX_CABECERA)
    if len(head) < 16 or head[:8] != KDBX:
        return None
    minor, major = struct.unpack_from("<HH", head, 8)
    ver = "v%d.%d" % (major, minor)

    # ---- 1) cabecera TLV
    fin, avance, campos = recorrer_tlvs(head, major, 12)
    if fin is None:
        return ("CABECERA PARCIAL", ver, avance if avance > 16 else None)
    if not cabecera_plausible(major, campos):
        return ("FALSA (campos de cabecera implausibles)", ver, None)

    # KDBX 2/3 no almacena tras la cabecera un hash que permita validarla. El
    # payload está cifrado, incluido su HashedBlockStream, así que el carver no
    # puede conocer el final exacto. Se conserva una ventana para validación o
    # reconstrucción posterior, sin llamarla "completa".
    if major < 4:
        disponible = max(0, le.tam - off)
        return ("KDBX3 CANDIDATO, LONGITUD DESCONOCIDA", ver,
                min(disponible, max_stream))

    if len(head) < fin + 32:
        # cortada antes del SHA-256: no se puede validar
        return ("CABECERA PARCIAL", ver, avance)

    # ---- 2) validación criptográfica de la cabecera
    if hashlib.sha256(head[:fin]).digest() != head[fin:fin + 32]:
        return ("FALSA (sha256 no coincide)", ver, None)

    # ---- 3) caminar el stream de bloques hasta el terminador
    # KDBX4: cabecera + SHA256(32) + HMAC(32) → p = fin + 64
    # KDBX3: cabecera + SHA256(32)           → p = fin + 32
    # bloque = hash(32) + len(4) + datos  →  cabecera de 36 bytes
    p = fin + 64
    while True:
        blk = le.read(off + p, 36)
        if len(blk) < 36:
            return ("CABECERA OK, STREAM CORTADO", ver,
                    min(p + len(blk), max(0, le.tam - off)))
        blen = struct.unpack_from("<I", blk, 32)[0]
        if blen == 0:
            return ("KDBX4 ESTRUCTURA COMPLETA", ver, p + 36)
        if blen > max_bloque:
            # longitud imposible → stream corrupto a partir de aquí
            return ("CABECERA OK, STREAM CORTADO", ver, p)
        p += 36 + blen
        if p > max_stream:
            return ("CABECERA OK, STREAM CORTADO", ver, None)


def extraer(le, off, tam, destino):
    """Copia [off, off+tam) a `destino`. Devuelve (bytes, sha256_hex)."""
    h = hashlib.sha256()
    restante = tam
    le.fh.seek(off)
    with open(destino + ".parcial", "xb") as out:
        while restante > 0:
            b = le.fh.read(min(8 << 20, restante))
            if not b:
                break
            out.write(b)
            h.update(b)
            restante -= len(b)
    if restante and off + tam - restante < le.tam:
        raise OSError("lectura corta al extraer")
    os.replace(destino + ".parcial", destino)
    return tam - restante, h.hexdigest()


def buscar_firmas(le, bloque):
    """Barrido secuencial del dispositivo. Devuelve la lista de offsets."""
    hits = []
    t0 = time.time()
    procesado = 0
    ultimo = 0
    trozo = max(CHUNK, (CHUNK // bloque) * bloque)
    solape = len(KDBX) - 1
    cola = b""
    with open(le.ruta, "rb", buffering=0) as f:      # 'rb' = solo lectura
        pos = 0
        while True:
            chunk = f.read(trozo)
            if not chunk:
                break
            pos += len(chunk)
            procesado += len(chunk)
            data = cola + chunk
            base = pos - len(data)
            i = data.find(KDBX)
            while i != -1:
                hits.append(base + i)
                i = data.find(KDBX, i + 1)
            cola = data[-solape:] if solape else b""
            if procesado - ultimo >= 8 << 30:
                ultimo = procesado
                el = max(time.time() - t0, 1)
                log("  escaneado %.0f GiB (%.0f MB/s)"
                    % (procesado / (1 << 30), procesado / el / 1e6))
    el = max(time.time() - t0, 1)
    log("  escaneo completo: %.2f GiB en %.0f s (%.0f MB/s)"
        % (procesado / (1 << 30), el, procesado / el / 1e6))
    return hits


# ------------------------------------------------------------------ main
def main(argv=None, preparada=False):
    ap = argparse.ArgumentParser(
        description="Carver genérico de .kdbx sobre un dispositivo crudo "
                    "(SOLO LECTURA)")
    ap.add_argument("--dispositivo", required=True,
                    help="dispositivo crudo o imagen (p. ej. /dev/sdb2)")
    ap.add_argument("--salida", required=True,
                    help="directorio de resultados (único destino de escritura)")
    ap.add_argument("--bloque", type=int, default=4096,
                    help="tamaño de bloque del fs (default 4096)")
    ap.add_argument("--todos", action="store_true",
                    help="guardar también streams cortados y cabeceras parciales")
    ap.add_argument("--max-candidato", type=int, default=MAX_STREAM,
                    help="máximo de bytes por candidato (default: 128 MiB)")
    args = ap.parse_args(argv)

    if args.bloque <= 0 or (args.bloque & (args.bloque - 1)):
        ap.error("--bloque debe ser una potencia de 2 (> 0)")
    if args.max_candidato < (1 << 20):
        ap.error("--max-candidato debe ser al menos 1 MiB")
    if not os.path.exists(args.dispositivo):
        log("ERROR: no existe %s" % args.dispositivo)
        return 1

    if not preparada:
        from destino import preparar
        args.dispositivo = os.path.realpath(args.dispositivo)
        preparar(args.dispositivo, args.salida)
        args.salida = "."
    candidatos = os.path.join(args.salida, "candidatos")
    os.makedirs(candidatos, exist_ok=True)

    le = Lector(args.dispositivo)
    log("=== Carver KeePass (.kdbx) %s ===" % datetime.datetime.now().strftime("%F %T"))
    log("  dispositivo : %s (%.2f GiB, solo lectura)"
        % (args.dispositivo, le.tam / (1 << 30)))
    log("  salida      : %s" % args.salida)
    log("  bloque      : %d B%s" % (args.bloque,
        "  (--todos: se guardan también los cortados)" if args.todos else ""))

    csv_path = os.path.join(args.salida, "kdbx.csv")
    vistos = set()            # dedupe por sha256 de los archivos completos
    contadores = {}
    guardados = falsos = duplicados = 0

    hits = buscar_firmas(le, args.bloque)
    log("  firmas KDBX encontradas: %d" % len(hits))

    with open(csv_path, "w", newline="") as cf:
        w = csv.writer(cf)
        w.writerow(["archivo", "version", "bytes", "estado", "offset", "sha256"])

        for off in hits:
            try:
                res = inspeccionar(le, off, args.max_candidato)
            except Exception as e:
                log("  offset %d: ERROR %s" % (off, e))
                continue
            if res is None:
                continue
            estado, ver, tam = res
            contadores[estado] = contadores.get(estado, 0) + 1
            log("  offset %d (bloque %d): %s %s"
                % (off, off // args.bloque, estado, ver))

            if estado.startswith("FALSA"):
                falsos += 1
                w.writerow(["", ver, "", estado, off, ""])
                continue

            es_completo = estado == "KDBX4 ESTRUCTURA COMPLETA"
            es_kdbx3 = estado.startswith("KDBX3 CANDIDATO")
            if not es_completo and not es_kdbx3 and not args.todos:
                continue                      # por defecto solo completos
            if tam is None:
                tam = args.max_candidato       # tope si no se conoce el fin


            slug = ("estructura_completa" if es_completo else
                    "kdbx3_longitud_desconocida" if es_kdbx3 else
                    "cortado" if "CORTADO" in estado else "parcial")
            nombre = "kdbx_off%d_%s_%s.kdbx" % (off, ver.replace(".", ""), slug)
            destino = os.path.join(candidatos, nombre)
            escritos, sha = extraer(le, off, tam, destino)
            if escritos < 16:
                os.unlink(destino)        # no dejar un archivo fuera del índice
                continue
            if sha in vistos:
                os.unlink(destino)
                duplicados += 1
                continue
            vistos.add(sha)
            guardados += 1
            w.writerow([nombre, ver, escritos, estado, off, sha])
            log("    → %s (%d bytes)" % (nombre, escritos))

    le.close()
    log("--- resumen ---")
    log("  firmas vistas            : %d" % len(hits))
    log("  KDBX4 ESTRUCTURA COMPLETA: %d"
        % contadores.get("KDBX4 ESTRUCTURA COMPLETA", 0))
    log("  KDBX3 longitud desconocida: %d"
        % contadores.get("KDBX3 CANDIDATO, LONGITUD DESCONOCIDA", 0))
    log("  CABECERA OK, STREAM CORT.: %d"
        % contadores.get("CABECERA OK, STREAM CORTADO", 0))
    log("  CABECERA PARCIAL         : %d" % contadores.get("CABECERA PARCIAL", 0))
    log("  firmas rechazadas         : %d" % falsos)
    log("  duplicados omitidos      : %d" % duplicados)
    log("  guardados en candidatos/ : %d" % guardados)
    log("  índice                   : %s" % csv_path)
    if guardados:
        log("  → Ningún candidato se confirma sin abrirlo con KeePassXC.")
    log("=== Fin carver .kdbx ===")
    if not preparada:
        os.unlink("INCOMPLETA")
    return 0


if __name__ == "__main__":
    sys.exit(main())
