#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Inspección estructural de una base KeePass (.kdbx) sin contraseña.

Lee la cabecera TLV, comprueba el SHA-256 de la cabecera (KDBX 4), recorre el
stream de bloques y describe el cifrado, la compresión y los parámetros del
KDF (AES-KDF o Argon2). NO descifra nada: solo dice qué hay dentro del archivo.

Sirve para tres cosas:

  * Mirar un candidato extraído cuando todavía no hay KeePassXC a mano.
  * Distinguir dos versiones de la misma base por su cabecera.
  * Reutilizar un único parser en el carver de disco, el del volcado y el
    validador, en vez de tres copias del mismo recorrido TLV.

Estados que devuelve `analizar()` (mismos textos que usa el carver):

  KDBX4 ESTRUCTURA COMPLETA          stream con terminador; aún hay que abrirlo
  KDBX3 CANDIDATO, LONGITUD DESCONOCIDA  cabecera plausible, payload cifrado
  CABECERA PARCIAL                   TLV no parseable (archivo cortado)
  FALSA (campos de cabecera implausibles)  la firma no es de una base real
  FALSA (sha256 no coincide)         cabecera manipulada o firma casual
  CABECERA OK / STREAM CORTADO       cabecera válida, stream incompleto
  CABECERA OK / STREAM CORRUPTO      longitud de bloque imposible
  CABECERA OK / STREAM >128MiB       más grande que el presupuesto

Uso:
  python3 kdbx_info.py candidatos/*.kdbx
  python3 kdbx_info.py --json candidato.kdbx
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import uuid

SIGNATURA = bytes([0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5])
MAX_CABECERA = 1 << 20        # ventana máxima de la cabecera TLV (1 MiB)
MAX_BLOQUE = 64 << 20         # longitud de bloque creíble
MAX_STREAM = 128 << 20        # presupuesto por candidato

# Cifrado, compresión y KDF: UUID de keepassxc (src/format/KeePass2.cpp).
CIFRADOS = {
    "31c1f2e6-bf71-4350-be58-05216afc5aff": "AES-256-CBC",
    "ad68f29f-576f-4bb9-a36a-d47af965346c": "Twofish-CBC",
    "d6038a2b-8b6f-4cb5-a524-339a31dbb59a": "ChaCha20",
}
COMPRESIONES = {0: "ninguna", 1: "gzip"}
KDFS = {
    "c9d9f39a-628a-4460-bf74-0d08c18a4fea": "AES-KDF (KDBX 3)",
    "7c02bb82-79a7-4ac0-927d-114a00648238": "AES-KDF (KDBX 4)",
    "ef636ddf-8c29-444b-91f7-a9a403e30a0c": "Argon2d",
    "9e298b19-56db-4773-b23d-fc3ec6f0a1e6": "Argon2id",
}

# Campos de la cabecera KDBX que el parser necesita ver para creerla.
CAMPOS_V4 = (2, 3, 4, 7, 11)
CAMPOS_V3 = (2, 3, 4, 5, 6, 7, 8, 9, 10)

ESTADO_COMPLETA = "KDBX4 ESTRUCTURA COMPLETA"
ESTADO_KDBX3 = "KDBX3 CANDIDATO, LONGITUD DESCONOCIDA"
ESTADO_PARCIAL = "CABECERA PARCIAL"
ESTADO_FALSA_CAMPOS = "FALSA (campos de cabecera implausibles)"
ESTADO_FALSA_SHA = "FALSA (sha256 no coincide)"
ESTADO_CORTADO = "CABECERA OK / STREAM CORTADO"
ESTADO_CORRUPTO = "CABECERA OK / STREAM CORRUPTO"
ESTADO_GRANDE = "CABECERA OK / STREAM >128MiB"

# Tipos del diccionario de variantes (KDBX 4).
_TIPOS_VARIANTE = {
    0x04: ("<I", 4),      # uint32
    0x05: ("<Q", 8),      # uint64
    0x08: ("<?", 1),      # bool
    0x0C: ("<i", 4),      # int32
    0x0D: ("<q", 8),      # int64
}


class CabeceraInvalida(ValueError):
    """La cabecera no es un KDBX parseable. El motivo va en el mensaje."""


def texto_uuid(datos):
    """UUID de 16 bytes en la forma canónica 8-4-4-4-12."""
    if len(datos) != 16:
        return datos.hex()
    return str(uuid.UUID(bytes=datos))


def leer_tlvs(datos, pos=12, mayor=4):
    """Recorre los campos TLV de la cabecera.

    Devuelve (fin, campos): `fin` es el offset tras EndOfHeader (tipo 0) y
    `campos` un dict tipo → [valores]. `fin` es None si el recorrido se corta.
    """
    ancho = 4 if mayor >= 4 else 2
    fmt = "<I" if ancho == 4 else "<H"
    campos = {}
    while pos + 1 + ancho <= len(datos):
        t = datos[pos]
        ln = struct.unpack_from(fmt, datos, pos + 1)[0]
        inicio = pos + 1 + ancho
        if ln > MAX_CABECERA or inicio + ln > len(datos):
            return None, campos
        campos.setdefault(t, []).append(datos[inicio:inicio + ln])
        pos = inicio + ln
        if t == 0:                    # EndOfHeader
            return pos, campos
    return None, campos


def leer_diccionario_variante(datos):
    """Diccionario de variantes de KDBX 4 (parámetros del KDF).

    Formato: versión u16, y por cada entrada tipo u8 + clave + valor. El tipo
    0 cierra la lista. Un tipo desconocido invalida la cabecera en vez de
    devolver un dict a medias.
    """
    if len(datos) < 2:
        raise CabeceraInvalida("diccionario de variantes vacío")
    (version,) = struct.unpack_from("<H", datos, 0)
    pos = 2
    salida = {}
    while pos < len(datos):
        tipo = datos[pos]
        if tipo == 0:
            return salida
        pos += 1
        if pos + 4 > len(datos):
            raise CabeceraInvalida("clave del diccionario truncada")
        ln_clave = struct.unpack_from("<I", datos, pos)[0]
        pos += 4
        if ln_clave > len(datos) - pos:
            raise CabeceraInvalida("clave del diccionario fuera del campo")
        clave = datos[pos:pos + ln_clave].decode("utf-8", "replace")
        pos += ln_clave
        if pos + 4 > len(datos):
            raise CabeceraInvalida("longitud de valor truncada")
        ln_valor = struct.unpack_from("<I", datos, pos)[0]
        pos += 4
        if ln_valor > len(datos) - pos:
            raise CabeceraInvalida("valor del diccionario fuera del campo")
        crudo = datos[pos:pos + ln_valor]
        pos += ln_valor
        if tipo in _TIPOS_VARIANTE:
            fmt, tam = _TIPOS_VARIANTE[tipo]
            if len(crudo) < tam:
                raise CabeceraInvalida("valor numérico truncado")
            salida[clave] = struct.unpack_from(fmt, crudo, 0)[0]
        elif tipo == 0x18:
            salida[clave] = crudo.decode("utf-8", "replace")
        elif tipo == 0x42:
            salida[clave] = crudo
        else:
            raise CabeceraInvalida("tipo de variante desconocido: 0x%02x" % tipo)
    raise CabeceraInvalida("diccionario de variantes sin terminador")


def version_kdf(campos):
    """(versión del diccionario, entradas) o (None, {}) si no hay campo 11."""
    if 11 not in campos:
        return None, {}
    crudo = campos[11][0]
    if len(crudo) < 2:
        raise CabeceraInvalida("parámetros de KDF vacíos")
    dicc = leer_diccionario_variante(crudo)
    return struct.unpack_from("<H", crudo, 0)[0], dicc


def cabecera(datos):
    """Parsea la cabecera. Devuelve dict o lanza CabeceraInvalida."""
    if len(datos) < 16:
        raise CabeceraInvalida("cabecera más corta que la firma")
    if datos[:8] != SIGNATURA:
        raise CabeceraInvalida("firma KDBX ausente")
    menor, mayor = struct.unpack_from("<HH", datos, 8)
    if mayor not in (2, 3, 4):
        raise CabeceraInvalida("versión mayor no soportada: %d" % mayor)
    fin, campos = leer_tlvs(datos, 12, mayor)
    if fin is None:
        raise CabeceraInvalida("campos TLV sin terminador")
    requeridos = CAMPOS_V4 if mayor >= 4 else CAMPOS_V3
    faltan = [c for c in requeridos if c not in campos]
    if faltan:
        raise CabeceraInvalida("faltan campos obligatorios: %s" %
                               ", ".join(str(c) for c in faltan))
    if len(campos[2][0]) != 16 or len(campos[3][0]) != 4 or len(campos[4][0]) != 32:
        raise CabeceraInvalida("longitudes de campo incoherentes")
    return {"version": "v%d.%d" % (mayor, menor), "mayor": mayor,
            "menor": menor, "fin": fin, "campos": campos}


def describir(cab):
    """Describe cifrado, compresión y KDF de una cabecera ya parseada."""
    campos = cab["campos"]
    cifrado = CIFRADOS.get(texto_uuid(campos[2][0]),
                           "desconocido (%s)" % texto_uuid(campos[2][0]))
    (compresion,) = struct.unpack_from("<I", campos[3][0], 0)
    info = {
        "version": cab["version"],
        "mayor": cab["mayor"],
        "cifrado": cifrado,
        "compresion": COMPRESIONES.get(compresion, "desconocida (%d)" % compresion),
        "fin_cabecera": cab["fin"],
        "kdf": None,
    }
    if cab["mayor"] >= 4 and 11 in campos:
        try:
            _ver, dicc = version_kdf(campos)
        except CabeceraInvalida:
            return info
        nombre = KDFS.get(texto_uuid(dicc.get("$UUID", b"")),
                          "desconocido")
        detalles = {"nombre": nombre}
        if "I" in dicc:
            detalles["iteraciones"] = dicc["I"]
        if "R" in dicc:
            detalles["rondas"] = dicc["R"]
        if "M" in dicc:
            detalles["memoria_mib"] = dicc["M"] // (1 << 20)
        if "P" in dicc:
            detalles["paralelismo"] = dicc["P"]
        info["kdf"] = detalles
    elif cab["mayor"] < 4 and 6 in campos:
        info["kdf"] = {"nombre": "AES-KDF (KDBX 3)",
                       "rondas": struct.unpack_from("<Q", campos[6][0], 0)[0]}
    return info


def recorrer_bloques(datos, cab, limite=MAX_STREAM, max_bloque=MAX_BLOQUE):
    """Camina el stream HMAC de KDBX 4 hasta el terminador.

    Devuelve (estado, longitud) donde `longitud` es el tamaño exacto del
    archivo si se conoce (bytes desde el inicio del candidato).
    """
    fin = cab["fin"]
    if cab["mayor"] < 4:
        return ESTADO_KDBX3, None
    if len(datos) < fin + 32:
        return ESTADO_PARCIAL, fin
    if hashlib.sha256(datos[:fin]).digest() != datos[fin:fin + 32]:
        return ESTADO_FALSA_SHA, None
    p = fin + 64                     # SHA-256 de cabecera + HMAC
    while True:
        if p + 36 > len(datos):
            # nunca por encima del final disponible: el bloque anterior pudo
            # declarar una longitud mayor que los datos que quedan
            return ESTADO_CORTADO, min(p, len(datos))
        blen = struct.unpack_from("<I", datos, p + 32)[0]
        if blen == 0:
            return ESTADO_COMPLETA, p + 36
        if blen > max_bloque:
            return ESTADO_CORRUPTO, p
        p += 36 + blen
        if p > limite:
            return ESTADO_GRANDE, None


def analizar(datos, limite=MAX_STREAM, max_bloque=MAX_BLOQUE):
    """Analiza un candidato completo en memoria.

    Devuelve {"estado", "version", "longitud", "info"} para cualquier entrada:
    no lanza nunca por datos corruptos, solo devuelve un estado que lo dice.
    """
    salida = {"estado": ESTADO_PARCIAL, "version": "?", "longitud": None,
              "info": None}
    try:
        cab = cabecera(datos)
    except CabeceraInvalida as exc:
        salida["motivo"] = str(exc)
        return salida
    salida["version"] = cab["version"]
    salida["info"] = describir(cab)
    estado, longitud = recorrer_bloques(datos, cab, limite, max_bloque)
    salida["estado"] = estado
    salida["longitud"] = longitud
    return salida


def inspeccionar_archivo(ruta):
    """Lee la cabecera de un .kdbx del disco y la describe."""
    with open(ruta, "rb") as f:
        datos = f.read(MAX_CABECERA)
    info = analizar(datos)
    info["archivo"] = os.path.basename(ruta)
    info["bytes"] = os.path.getsize(ruta)
    # Con la cabecera en la mano, comprobamos el SHA aunque el stream no quepa.
    try:
        cab = cabecera(datos)
    except CabeceraInvalida:
        return info
    if cab["mayor"] >= 4 and len(datos) >= cab["fin"] + 32:
        info["sha256_cabecera"] = (hashlib.sha256(datos[:cab["fin"]]).digest()
                                   == datos[cab["fin"]:cab["fin"] + 32])
    else:
        info["sha256_cabecera"] = None
    return info


def formatear(info):
    """Texto legible de una inspección."""
    lineas = ["%s  (%d B)" % (info["archivo"], info["bytes"])]
    lineas.append("  versión    : KDBX %s" % info["version"].lstrip("v"))
    det = info["info"]
    if det:
        lineas.append("  cifrado    : %s" % det["cifrado"])
        lineas.append("  compresión : %s" % det["compresion"])
        kdf = det["kdf"]
        if kdf:
            extra = ", ".join("%s=%s" % (k, v) for k, v in kdf.items()
                              if k != "nombre")
            lineas.append("  kdf        : %s%s" %
                          (kdf["nombre"], " (%s)" % extra if extra else ""))
    sha = info.get("sha256_cabecera")
    lineas.append("  cabecera   : %s" %
                  ("sha256 OK" if sha else
                   "sha256 NO COINCIDE" if sha is False else "sin verificar"))
    estado = info["estado"]
    if info["longitud"]:
        estado += " (%d B)" % info["longitud"]
    lineas.append("  stream     : %s" % estado)
    if info.get("motivo"):
        lineas.append("  motivo     : %s" % info["motivo"])
    return "\n".join(lineas)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Inspección estructural de .kdbx (sin contraseña)")
    ap.add_argument("archivos", nargs="+", help="una o más bases .kdbx")
    ap.add_argument("--json", action="store_true", help="salida JSON")
    args = ap.parse_args(argv)

    fallos = 0
    salida = []
    for ruta in args.archivos:
        if not os.path.isfile(ruta):
            print("ERROR: no existe %s" % ruta, file=sys.stderr)
            fallos += 1
            continue
        info = inspeccionar_archivo(ruta)
        salida.append(info)
        if info["estado"] not in (ESTADO_COMPLETA, ESTADO_KDBX3):
            fallos += 1
    if args.json:
        print(json.dumps(salida, indent=2, ensure_ascii=False))
    else:
        print("\n".join(formatear(i) for i in salida))
    return 1 if fallos else 0


if __name__ == "__main__":
    sys.exit(main())
