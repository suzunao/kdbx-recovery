#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Validación REAL de bases .kdbx: abrirlas con KeePassXC y comprobarlas.

NO intenta descifrar: la contraseña solo la tiene el usuario. Lo que hace:

  1. Detecta la CLI de KeePassXC (snap / PATH)
  2. Comprueba que el snap puede LEER el destino (interfaz removable-media)
  3. Pide la contraseña UNA vez (getpass: no se muestra, no se registra)
  4. `db-info`  → ¿abre? + cifrado/KDF + **número de apuntes y grupos**
  5. `ls`       → lista las entradas (nombres)
  6. Reporta cada archivo: ABRIble / contraseña incorrecta / corrupto

La contraseña viaja por **stdin** a la CLI (nunca por argv, no queda en logs).

Uso:
  python3 validar_kdbx.py --dir <USB>/kdbx
  python3 validar_kdbx.py --archivo /ruta/archivo.kdbx
"""
import argparse
import getpass
import os
import re
import shutil
import subprocess
import sys


def log(*a):
    print(*a, flush=True)


# ---------------------------------------------------------- localizar CLI
def localizar_cli():
    """Devuelve la lista de comando base para la CLI de KeePassXC."""
    for c in ("/snap/bin/keepassxc.cli",        # nombre real del snap (punto)
              "/snap/bin/keepassxc-cli"):
        if os.path.exists(c):
            return [c]
    if shutil.which("keepassxc-cli"):
        return ["keepassxc-cli"]
    if shutil.which("snap"):
        try:
            r = subprocess.run(["snap", "list", "keepassxc"],
                               capture_output=True, text=True, timeout=15)
            if r.returncode == 0 and r.stdout.strip():
                return ["snap", "run", "keepassxc.cli"]
        except Exception:
            pass
    return None


def snap_puede_leer(ruta):
    """True si el snap puede leer `ruta` (interfaz removable-media)."""
    absr = os.path.abspath(ruta)
    if not absr.startswith(("/run/media", "/media", "/mnt")):
        return True, None            # home o /tmp → interfaz 'home' ya conectada
    try:
        r = subprocess.run(["snap", "connections", "keepassxc"],
                           capture_output=True, text=True, timeout=15)
        for l in r.stdout.splitlines():
            if "removable-media" in l:
                # columna 3 = plug-side, columna 4 = slot; '-' = sin conectar
                campos = l.split()
                conectado = len(campos) >= 4 and campos[3] != "-"
                return conectado, campos
    except Exception:
        pass
    return None, None                # no se pudo determinar


def asegurar_acceso(ruta, base):
    """Si el snap no puede leer el destino, intenta conectar removable-media."""
    ok, campos = snap_puede_leer(ruta)
    if ok:
        return True
    if ok is None:
        log("  AVISO: no pude verificar el acceso del snap al destino.")
        return True                   # dejamos que lo intente
    log("  ⚠  El snap de KeePassXC NO puede leer el USB "
        "(interfaz 'removable-media' sin conectar).")
    if not sys.stdin.isatty():
        log("     (sin terminal: no puedo pedir sudo aquí)")
        log("     Ejecute:  sudo snap connect keepassxc:removable-media")
        return False
    log("     Intento conectarla (requiere sudo, se pedirá contraseña)…")
    try:
        r = subprocess.run(["sudo", "snap", "connect",
                            "keepassxc:removable-media"],
                           timeout=90)
        if r.returncode == 0:
            log("  ✅ interfaz conectada")
            return True
    except Exception as e:
        log(f"  (no se pudo conectar: {e})")
    log("     Alternativa manual:  sudo snap connect keepassxc:removable-media")
    log("     O copie el .kdbx a su carpeta personal y valide desde allí.")
    return False


# ------------------------------------------------------------ ejecución
def ejecutar(base, args, passwd, capturar=True, timeout=180):
    """Ejecuta la CLI con la contraseña por stdin (nunca por argv)."""
    cmd = base + args
    try:
        if capturar:
            r = subprocess.run(cmd, input=(passwd + "\n").encode(),
                               stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT,
                               timeout=timeout)
            return r.returncode, r.stdout.decode("utf-8", "replace")
        r = subprocess.run(cmd, input=(passwd + "\n").encode(),
                           timeout=timeout)
        return r.returncode, ""
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except FileNotFoundError:
        return 127, "no encontrado"


def clasificar(salida):
    """¿Por qué falló?"""
    s = salida.lower()
    if "credenciales inv" in s or "hmac" in s or "invalid credentials" in s:
        return "contraseña incorrecta"
    if "no encontrado" in s or "not found" in s:
        return "archivo no encontrado"
    if "incapaz de abrir" in s or "unable to open" in s:
        return "sin permiso de lectura (¿interfaz del snap?)"
    if "corrupt" in s:
        return "archivo corrupto"
    return "error desconocido"


CAMPO = {
    "apuntes":  re.compile(r"N[uú]mero de apuntes:\s*(\d+)"),
    "grupos":   re.compile(r"N[uú]mero de grupos:\s*(\d+)"),
    "cifrado":  re.compile(r"Cifrado:\s*(.+)"),
    "kdf":      re.compile(r"KDF:\s*(.+)"),
    "uuid":     re.compile(r"UUID:\s*(.+)"),
}


def analizar(ruta, base, passwd, listar=True):
    """Devuelve (estado, datos) de una base concreta."""
    res = {"archivo": os.path.basename(ruta), "bytes": os.path.getsize(ruta)}

    # ---- 1) ¿abre?  (db-info da cifrado + nº de apuntes)
    rc, out = ejecutar(base, ["db-info", ruta], passwd)
    if rc != 0 or "Error al leer" in out or "Fallo al abrir" in out:
        return clasificar(out), res

    for k, pat in CAMPO.items():
        m = pat.search(out)
        if m:
            res[k] = m.group(1).strip()
    res["info"] = out.strip()

    # ---- 2) listar entradas (ls)
    if listar:
        rc2, out2 = ejecutar(base, ["ls", ruta], passwd)
        if rc2 == 0:
            lineas = [l for l in out2.splitlines()
                      if l.strip() and not l.startswith("Introduzca")]
            # marcadores de grupo vacío no son apuntes
            lineas = [l for l in lineas
                      if l.strip() not in ("[vacío]", "[empty]", "(vacío)")]
            res["entradas"] = lineas
    return "OK", res


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Validar .kdbx con KeePassXC")
    ap.add_argument("--dir", help="carpeta con los .kdbx extraídos")
    ap.add_argument("--archivo", help="validar un archivo concreto")
    ap.add_argument("--sin-listar", action="store_true",
                    help="solo comprobar que abre, sin listar entradas")
    ap.add_argument("--password", help=argparse.SUPPRESS)   # uso interno/tests
    args = ap.parse_args()

    # reunir candidatos
    if args.archivo:
        rutas = [args.archivo]
    elif args.dir:
        if not os.path.isdir(args.dir):
            log(f"ERROR: no existe la carpeta {args.dir}")
            return 1
        rutas = [os.path.join(args.dir, f) for f in sorted(os.listdir(args.dir))
                 if "kdbx" in f.lower() and os.path.isfile(os.path.join(args.dir, f))]
    else:
        ap.error("indique --dir o --archivo")

    rutas = [r for r in rutas if os.path.isfile(r)]
    if not rutas:
        log("No hay archivos .kdbx que validar.")
        return 1

    # el snap tiene /tmp PRIVADO: no ve nuestros ficheros ahí
    for r in rutas:
        if os.path.abspath(r).startswith("/tmp/"):
            log("AVISO: el destino está en /tmp y el snap de KeePassXC")
            log("       tiene /tmp privado → NO lo va a ver.")
            log("       Copie los .kdbx a su carpeta personal o al USB.")
            log("       (p. ej.  cp <fichero> ~/  y valide desde ~/)")
            break

    base = localizar_cli()
    if base is None:
        log("ERROR: no encuentro la CLI de KeePassXC.")
        log("  Instale:  sudo snap install keepassxc")
        log("  Sin la CLI todavía puede revisar la estructura de cada archivo")
        log("  (cabecera, cifrado, KDF y si el stream está completo) con:")
        destino = (os.path.join(args.dir, "*.kdbx") if args.dir
                   else args.archivo)
        log("     python3 %s %s"
            % (os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "kdbx_info.py"), destino))
        return 1
    log(f"CLI: {' '.join(base)}")
    log(f"Archivos: {len(rutas)} en {args.dir or args.archivo}")

    # ---- acceso del USB al snap
    if not asegurar_acceso(rutas[0], base):
        return 1

    # ---- contraseña (una sola vez, sin eco)
    passwd = args.password
    if passwd is None:
        if sys.stdin.isatty():
            # terminal real: prompt sin eco (getpass)
            try:
                passwd = getpass.getpass(
                    "\nContraseña de la base (no se muestra ni se registra): ")
            except Exception:
                passwd = input("Contraseña: ")
        else:
            # sin tty (tubería/script): se lee por stdin
            sys.stdout.write("\nContraseña de la base: ")
            sys.stdout.flush()
            passwd = sys.stdin.readline().rstrip("\n")
    if not passwd:
        log("Sin contraseña: no se puede validar.")
        return 1

    log("\n" + "=" * 62)
    ok_total = 0
    for r in rutas:
        log(f"\n▶ {os.path.basename(r)}  ({os.path.getsize(r)} B)")
        estado, res = analizar(r, base, passwd, listar=not args.sin_listar)

        if estado == "OK":
            ok_total += 1
            log("  ✅ ABRE CORRECTAMENTE")
            for k, etiqueta in (("cifrado", "Cifrado"), ("kdf", "KDF"),
                                ("grupos", "Grupos"), ("apuntes", "Apuntes")):
                if k in res:
                    log(f"     {etiqueta:10}: {res[k]}")
            ents = res.get("entradas")
            if ents is not None:
                log(f"  📋 LISTA DE APUNTES ({len(ents)}):")
                for l in ents[:80]:
                    log(f"       {l}")
                if len(ents) > 80:
                    log(f"       … y {len(ents) - 80} más")
        else:
            log(f"  ❌ NO ABRE: {estado}")
            if estado == "contraseña incorrecta":
                log("     (¿otra contraseña? vuelva a lanzar la opción)")

    log("\n" + "=" * 62)
    log(f"RESUMEN: {ok_total}/{len(rutas)} base(s) abribles con esa contraseña")
    if ok_total == len(rutas):
        log("→ La recuperación fue CORRECTA: los archivos son íntegros y "
            "abren con su contraseña.")
    elif ok_total:
        log("→ Algunas abren y otras no: revise la contraseña o los "
            "archivos marcados como parciales.")
    else:
        log("→ Ninguna abrió: compruebe la contraseña (o que los archivos "
            "sean realmente sus bases).")
    return 0 if ok_total == len(rutas) else 2


if __name__ == "__main__":
    sys.exit(main())
