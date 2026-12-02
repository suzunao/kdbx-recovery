#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Informe de recuperabilidad: qué se puede y qué NO recuperar del volcado.

Analiza la copia (solo lectura) y emite un Markdown con:
  - imágenes (completas/parciales)
  - PDF, ZIP/Office (docx/xlsx), KDBX (cabecera+stream), vídeo, binarios
  - conclusiones y límites
"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from comun import Volcado, find_offsets, find_marker, cajas_fin  # noqa: E402
from carvar_fotos import FORMATOS  # noqa: E402
from carvar_kdbx import inspeccionar as inspeccionar_kdbx  # noqa: E402

KDBX = bytes([0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5])
MAX = 64 << 20


def log(*a):
    print(*a, flush=True)


def estado_kdbx(dump, off):
    """Usa el mismo parser versionado que el carver KDBX."""
    try:
        res = inspeccionar_kdbx(dump, off)
    except Exception:
        return None
    return res[0] if res else None


def estado_pdf(dump, off):
    fin = find_marker(dump, off + 4, off + (32 << 20), b"%%EOF")
    return "completo" if fin is not None else "parcial (sin %%EOF)"


def estado_zip(dump, off):
    fin = find_marker(dump, off + 4, off + (64 << 20), b"PK\x05\x06")
    return "completo" if fin is not None else "parcial (sin EOCD)"


def estado_video(dump, off):
    head = dump.read(off, 12)
    if len(head) < 12 or head[4:8] != b"ftyp":
        return None
    fin = cajas_fin(dump, off)
    return "completo (cajas)" if fin else "parcial (cajas)"


def contar(dump, sig, validador, limit=5000):
    total = comp = par = 0
    for off in find_offsets(dump, sig):
        total += 1
        if total > limit:
            break
        try:
            est = validador(dump, off)
        except Exception:
            est = None
        if est is None:
            total -= 1
            continue
        if est.startswith("completo") or "COMPLETO" in est or \
                "ESTRUCTURA COMPLETA" in est:
            comp += 1
        else:
            par += 1
    return total, comp, par


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--volcado", required=True)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    dump = Volcado(args.volcado)
    out = args.out or os.path.join(args.volcado, "informe_recuperabilidad.md")
    log(f"=== Informe de recuperabilidad {time.strftime('%F %T')} ===")

    filas = []

    # imágenes (rápido: solo contadores, reutiliza validadores)
    img_total = img_comp = img_par = 0
    for (fmt, sig, extractor, ext) in FORMATOS:
        t = c = p = 0
        for off in find_offsets(dump, sig):
            t += 1
            if t > 3000:
                break
            try:
                res = extractor(dump, off)
            except Exception:
                res = None
            if not res:
                t -= 1
                continue
            data, estado = res
            if len(data) < 2048:
                t -= 1
                continue
            if estado.startswith("completo"):
                c += 1
            else:
                p += 1
        if t:
            filas.append((f"Imágenes {fmt}", t, c, p))
            img_total += t
            img_comp += c
            img_par += p

    log(f"  imágenes: {img_total} ({img_comp} completas)")
    t, c, p = contar(dump, b"%PDF", estado_pdf)
    if t:
        filas.append(("Documentos PDF", t, c, p))
        log(f"  PDF: {t} ({c} completos)")
    t, c, p = contar(dump, b"PK\x03\x04", estado_zip)
    if t:
        filas.append(("ZIP / Office (docx, xlsx, odt…)", t, c, p))
        log(f"  ZIP: {t} ({c} completos)")
    t, c, p = contar(dump, KDBX, estado_kdbx)
    if t:
        filas.append(("Bases KeePass (.kdbx)", t, c, p))
        log(f"  KDBX: {t} ({c} completos)")
    t, c, p = contar(dump, b"\x00\x00\x00\x18ftyp", estado_video, limit=500)
    t2, c2, p2 = contar(dump, b"\x00\x00\x00\x1cftyp", estado_video, limit=500)
    t3, c3, p3 = contar(dump, b"\x00\x00\x00\x20ftyp", estado_video, limit=500)
    tv, cv, pv = t + t2 + t3, c + c2 + p2, p + p3
    if tv:
        filas.append(("Vídeo/contenedores (mp4, mov…)", tv, cv, pv))
        log(f"  vídeo: {tv} ({cv} completos)")
    t = sum(1 for _ in find_offsets(dump, b"\x7fELF"))
    if t:
        filas.append(("Binarios ELF (solo detección)", t, 0, t))
    t = sum(1 for _ in find_offsets(dump, b"MZ\x90\x00"))
    if t:
        filas.append(("Ejecutables PE/Windows (solo detección)", t, 0, t))

    # ---------------------------------------------------------- informe
    md = []
    md.append("# Informe de recuperabilidad del volcado de memoria\n")
    md.append(f"- Volcado: `{args.volcado}`")
    md.append(f"- Tamaño: **{dump.size / 2**30:.2f} GiB** en "
              f"{len(dump.partes)} parte(s)")
    md.append(f"- Generado: {time.strftime('%F %T')}\n")
    md.append("## Hallazgos\n")
    md.append("| Categoría | Firmas válidas | Completas | Parciales |")
    md.append("|---|---:|---:|---:|")
    for (nom, t, c, p) in filas:
        md.append(f"| {nom} | {t} | {c} | {p} |")
    if not filas:
        md.append("| (sin hallazgos) | 0 | 0 | 0 |")
    md.append("\n> «Completas» = con marcador final estructural. En KDBX esto "
              "no garantiza autenticidad ni apertura; KeePassXC es la prueba "
              "final. «Parciales» = la firma está pero el contenido se "
              "cortó o su longitud no puede deducirse.\n")

    md.append("## Qué se puede recuperar\n")
    md.append("- Fotos y vídeos que se **vieron o recibieron** (caché de "
              "disco en RAM).")
    md.append("- Documentos abiertos/vistos recientemente (PDF, Office).")
    md.append("- Contraseñas y claves de sesiones **desbloqueadas** en RAM "
              "(p. ej. KeePassXC abierto, tokens, cookies de sesión).")
    md.append("- Bases `.kdbx` candidatas; solo se confirman abriéndolas con "
              "KeePassXC y la contraseña correcta.")
    md.append("- Cadenas de terminal, logs, mensajes y texto en general.\n")

    md.append("## Qué NO se puede recuperar\n")
    md.append("| Motivo | Detalle |")
    md.append("|---|---|")
    md.append("| Página libre **sobrescrita** | Si la RAM ya reasignó la "
              "página, el dato desapareció |")
    md.append("| Datos **cifrados** sin clave en RAM | Solo sale el blob, "
              "no el contenido |")
    md.append("| Archivos **nunca abiertos** | Nunca ocuparon páginas |")
    md.append("| Swap **no usado** o ya liberado | No está en el volcado |")
    md.append("| Firmas **sin marcador final** (TIFF, RAW, CIFF…) | Se "
              "detectan pero no se extraen para evitar basura |")
    md.append("| Volcado **parcial** | Revisar `volcado.info.json` → "
              "`faltantes` |\n")

    md.append("## Cómo mejorar la recuperabilidad\n")
    md.append("1. Volcar con el sistema **lo menos activo posible** (la "
              "actividad sobrescribe páginas libres).")
    md.append("2. No usar limpiadores de memoria ni reiniciar antes del "
              "volcado.")
    md.append("3. Si buscas algo concreto (una foto, una contraseña), "
              "ejecuta la opción **6) Buscar cadenas** del menú.\n")

    dump.close()
    with open(out, "w") as f:
        f.write("\n".join(md) + "\n")
    log(f"=== Informe -> {out} ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
