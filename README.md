# KDBX Recovery

**KDBX Recovery** busca archivos `.kdbx` en una partición Linux ext4 o en una imagen de esa partición. Puede reconstruir una base fragmentada si el journal conserva su mapa de bloques y el contenido sigue legible. Para abrirla necesitarás las credenciales originales, incluido el archivo de clave si usabas uno.

## Empezar

Si la base estaba en el disco desde el que estás usando Linux, arranca desde un USB live. Descarga KDBX Recovery en otro disco. Puedes usar **Code → Download ZIP** en GitHub y extraer la carpeta allí.

Abre una terminal en la carpeta del proyecto y ejecuta:

```bash
python3 recuperar
```

1. Elige **el disco que contenía la base** por su nombre y tamaño, o selecciona una **imagen de la partición** si ya tienes una copia.
2. Elige una carpeta en otro disco y confirma la búsqueda. En escritorios con Zenity podrás elegir archivos y carpetas con el ratón.
3. Abre los archivos encontrados con KeePassXC. Usa tu contraseña habitual y comprueba que reconoces tus entradas.

El asistente se encarga de las dos búsquedas y muestra dónde quedaron los resultados. Si el disco falla al leer o quieres conservar una copia antes de buscar, sigue el procedimiento de adquisición de abajo.

## Primero, conserva lo que queda

1. Revisa la papelera, tus copias de seguridad y el historial de versiones de tu servicio de sincronización desde otro equipo cuando sea posible.
2. Si la base estaba en el disco del sistema, deja de usar ese sistema y arranca desde un USB live para la recuperación desde disco. Las instalaciones, descargas, reparaciones y operaciones de TRIM pueden reducir las posibilidades de recuperar los datos.
3. Prepara **otro disco físico** con espacio para una imagen del tamaño de la partición y para los resultados. Para los ejemplos usa un destino Linux que admita permisos privados, como ext4. Si el disco afectado presenta errores de lectura, prioriza una imagen con GNU ddrescue y conserva su mapa de rescate.

## Recuperar desde una imagen

En el sistema de análisis necesitas Linux, Bash, Python 3 y las utilidades de `util-linux` y `coreutils`. Para comprobar una base instala KeePassXC. Descarga el proyecto en el disco de trabajo y entra en su directorio:

```bash
git clone https://github.com/suzunao/kdbx-recovery.git
cd kdbx-recovery
```

**1. Identifica la partición.** Comprueba el sistema de archivos, el tamaño y los puntos de montaje. Si ya tienes una imagen cruda de la **partición ext4** sin montar, pasa al siguiente paso. Una imagen de todo el disco con tabla de particiones requiere identificar y exponer primero la partición ext4 en solo lectura.

```bash
lsblk -o NAME,PATH,SIZE,FSTYPE,MODEL,MOUNTPOINTS
```

**2. Prepara la imagen.** Este ejemplo es para un disco sano y una partición desmontada. Sustituye las rutas por las tuyas. Confirma con `findmnt` que el disco externo está montado donde esperas antes de crear la carpeta. `oflag=excl` protege una imagen preexistente.

```bash
FUENTE=/dev/sdXN
EXTERNO=/ruta/al/disco-externo
findmnt --mountpoint "$EXTERNO"
```

```bash
CASO="$EXTERNO/caso-keepass"
mkdir -m 700 -- "$CASO" &&
  sudo dd if="$FUENTE" of="$CASO/particion.img" bs=4M oflag=excl conv=fsync status=progress &&
  sudo chown "$(id -u):$(id -g)" "$CASO/particion.img"
```

**3. Ejecuta la búsqueda.** Indica la imagen y una carpeta para los resultados. Una imagen legible se analiza como usuario normal. El asistente busca firmas KDBX y después examina el journal JBD2. En una terminal puede pedir confirmación de la fuente. La opción `--no-validar` deja la apertura para el paso siguiente.

```bash
IMAGEN="$CASO/particion.img"
DESTINO="$CASO/resultados"
sha256sum "$IMAGEN" > "$CASO/imagen.sha256"
bash disco/recuperar_kdbx.sh --dispositivo "$IMAGEN" --salida "$DESTINO" --no-validar
sha256sum -c "$CASO/imagen.sha256"
```

**4. Abre los candidatos.** Usa la carpeta que el asistente imprime como **Directorio de resultados**. Si pediste una carpeta ya existente, crea una sesión nueva en su interior. En `candidatos/` encontrarás las bases posibles. Abre cada una con KeePassXC e identifica una entrada conocida. Con la CLI puedes ejecutar el siguiente comando, sustituyendo la ruta por la del candidato:

```bash
keepassxc-cli ls "/ruta/a/la/sesion/candidatos/archivo.kdbx"
```

KeePassXC pedirá la contraseña. Si usabas un archivo de clave o un dispositivo adicional, abre el candidato en la aplicación con esos mismos factores. Si tienes un SHA‑256 anterior al borrado, compáralo con el del candidato. Guarda una copia de la base que abra correctamente en un lugar seguro.

## Interpretar los resultados

| Lo que encuentras | Cómo usarlo |
|---|---|
| `informe.txt` | Muestra qué inodo y qué secuencia del journal dieron lugar a cada candidato. Puede haber varias versiones con la misma cabecera. |
| `kdbx.csv` | Registra hallazgos del buscador por firmas, offsets y, para los archivos extraídos, su hash. |
| `dirents_kdbx.txt` | Contiene nombres asociados a inodos. Un nombre superviviente por sí solo no garantiza que sobreviva el contenido. |
| `ESTRUCTURA-COMPLETA` | La estructura KDBX4 parece coherente. La apertura autenticada y una entrada reconocible permiten identificar una copia útil. |
| `INCOMPLETA` o `.parcial` | La sesión sigue en curso o terminó con un fallo. Revisa el error y el espacio libre antes de repetirla en una sesión nueva. |
| Cero candidatos | Comprueba que elegiste la partición correcta. La reutilización de bloques, TRIM, un journal sobrescrito o una característica ext4 sin soporte pueden impedir la recuperación. |

### Revisar un candidato antes de abrirlo

`lib/kdbx_info.py` describe una base sin pedir la contraseña: versión, cifrado, compresión, parámetros del KDF y si el stream de bloques termina donde debe. Sirve cuando todavía no tienes KeePassXC a mano o cuando quieres distinguir dos versiones de la misma base por su cabecera.

```bash
python3 lib/kdbx_info.py resultados/candidatos/*.kdbx
python3 lib/kdbx_info.py --json resultados/candidatos/base.kdbx
```

La salida indica `sha256 OK` cuando la cabecera cuadra con su propio hash. Eso no confirma que la contraseña abra el archivo: la prueba definitiva sigue siendo abrirlo con KeePassXC.

El minador admite un journal interno y extents de archivo almacenados directamente en el inodo. El repositorio incluye también un menú de análisis de memoria para equipos que siguen encendidos. La captura de RAM es un procedimiento distinto y el contenido cambia durante la adquisición. [Metodología](METODOLOGIA.md) · [Referencia del módulo de disco](disco/README.md).

## Pruebas

Las pruebas construyen imágenes ext4/JBD2 y bases KDBX sintéticas en un directorio temporal: no tocan discos ni necesitan una base real.

```bash
python3 -m pytest
```

## Colaborar

Puedes comunicar un fallo, sugerir una mejora o enviar un cambio. [Issues](https://github.com/suzunao/kdbx-recovery/issues) · [Guía de contribución](CONTRIBUTING.md) · [Licencia MIT](LICENSE).
