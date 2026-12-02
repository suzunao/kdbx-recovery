# -*- coding: utf-8 -*-
"""Configuración de pytest: los módulos viven en lib/ y disco/ (sin paquete)."""
import os
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for sub in ("lib", "disco"):
    ruta = os.path.join(RAIZ, sub)
    if ruta not in sys.path:
        sys.path.insert(0, ruta)
