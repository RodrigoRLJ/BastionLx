#!/bin/bash
# Instalacion de bastionlx (Fase 3): directorios con sus permisos, configuracion, programa en /opt/bastionlx
# (venv NUEVO, sin -e) y envoltorio bastionlx-env. Se ejecuta A MANO en la VM, como root, desde cualquier
# sitio (usa la ruta del propio guion para localizar el proyecto):
#
#     sudo ./02-instalar.sh --dry-run     # solo muestra lo que haria
#     sudo ./02-instalar.sh               # instala
#
# Es idempotente: los directorios y ficheros se comprueban y solo se tocan si difieren. El programa se
# reinstala siempre desde cero; el /opt/bastionlx anterior se aparta (no se borra) a /opt/bastionlx.previo-FECHA.
set -eu
set -o pipefail

umask 022

PROYECTO=$(cd "$(dirname "$0")/.." && pwd)
DESPLIEGUE=$PROYECTO/despliegue
DESTINO=/opt/bastionlx
DRY=0

for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY=1 ;;
        -h|--help) echo "Uso: $0 [--dry-run]"; exit 0 ;;
        *) echo "error: argumento desconocido: $arg (uso: $0 [--dry-run])" >&2; exit 1 ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "error: este guion debe ejecutarse como root (sudo $0 ...)" >&2
    exit 1
fi

ejecutar() {
    if [ "$DRY" -eq 1 ]; then
        echo "[dry-run] $*"
    else
        echo "+ $*"
        "$@"
    fi
}

estado_de() {
    stat -c '%U:%G %a' "$1"
}

# Crea un directorio root:root con el modo dado, o corrige el que exista.
directorio() {
    local ruta=$1 modo=$2
    if [ ! -d "$ruta" ]; then
        ejecutar install -d -m "$modo" -o root -g root "$ruta"
        # install -d no siempre aplica el bit sticky: se fija a continuacion
        ejecutar chmod "$modo" "$ruta"
    elif [ "$(estado_de "$ruta")" = "root:root $modo" ]; then
        echo "= $ruta ya es root:root $modo"
    else
        echo "~ $ruta era $(estado_de "$ruta"): se corrige a root:root $modo"
        ejecutar chown root:root "$ruta"
        ejecutar chmod "$modo" "$ruta"
    fi
}

# --- comprobaciones previas ---------------------------------------------------------------------
for orden in python3 install stat mktemp head grep cp; do
    command -v "$orden" >/dev/null 2>&1 || { echo "error: falta el comando $orden" >&2; exit 1; }
done
for f in pyproject.toml README.md scripts/bastionlx src/bastionlx/__main__.py \
         despliegue/bastionlx-env despliegue/config.toml.example; do
    [ -e "$PROYECTO/$f" ] || { echo "error: falta $PROYECTO/$f" >&2; exit 1; }
done
[ "$DRY" -eq 1 ] && echo "== MODO --dry-run: no se cambia nada =="

# --- directorios --------------------------------------------------------------------------------
echo
echo "== Directorios =="
directorio /var/lib/bastionlx 700
directorio /var/spool/bastionlx 755
directorio /var/spool/bastionlx/pendientes 1733
directorio /var/spool/bastionlx/trabajo 700
directorio /var/spool/bastionlx/cuarentena 700
directorio /var/spool/bastionlx/estado 755
directorio /etc/bastionlx 755

# Credenciales de los admins (Fase 4): root:root 0700. Si ya existe NO se corrige ni se toca nada de lo que
# hay dentro (los .cred): solo se avisa si el modo o el dueno no son los correctos.
DIR_AUTH=/etc/bastionlx/auth
if [ ! -e "$DIR_AUTH" ] && [ ! -L "$DIR_AUTH" ]; then
    ejecutar install -d -m 0700 -o root -g root "$DIR_AUTH"
elif [ -L "$DIR_AUTH" ] || [ ! -d "$DIR_AUTH" ]; then
    echo "aviso: $DIR_AUTH existe y no es un directorio normal: revisalo a mano (no se toca)" >&2
elif [ "$(estado_de "$DIR_AUTH")" = "root:root 700" ]; then
    echo "= $DIR_AUTH ya es root:root 700 (no se toca su contenido)"
else
    echo "aviso: $DIR_AUTH es $(estado_de "$DIR_AUTH") y deberia ser root:root 700." >&2
    echo "       No se cambia (ni su contenido): corrigelo a mano con chown root:root y chmod 0700 sobre el directorio." >&2
fi

# --- configuracion ------------------------------------------------------------------------------
echo
echo "== Configuracion =="
CONFIG=/etc/bastionlx/config.toml
if [ ! -e "$CONFIG" ]; then
    ejecutar install -m 644 -o root -g root "$DESPLIEGUE/config.toml.example" "$CONFIG"
elif [ "$(estado_de "$CONFIG")" = "root:root 644" ]; then
    echo "= $CONFIG ya existe (root:root 644): no se sobrescribe"
else
    echo "~ $CONFIG era $(estado_de "$CONFIG"): se corrige a root:root 644 (contenido intacto)"
    ejecutar chown root:root "$CONFIG"
    ejecutar chmod 644 "$CONFIG"
fi

ENTORNO=/etc/bastionlx/env
if [ -e "$ENTORNO" ]; then
    if [ "$(estado_de "$ENTORNO")" = "root:root 600" ]; then
        echo "= $ENTORNO ya es root:root 600"
    else
        echo "~ $ENTORNO era $(estado_de "$ENTORNO"): se corrige a root:root 600"
        ejecutar chown root:root "$ENTORNO"
        ejecutar chmod 600 "$ENTORNO"
    fi
else
    echo "aviso: no existe $ENTORNO (correo desactivado de hecho). Crealo a mano a partir de despliegue/env.example." >&2
fi

# --- programa en /opt/bastionlx -----------------------------------------------------------------
echo
echo "== Programa en $DESTINO (venv nuevo, sin -e) =="
if [ -e "$DESTINO" ] || [ -L "$DESTINO" ]; then
    PREVIO="$DESTINO.previo-$(date +%Y%m%d%H%M%S)"
    echo "~ $DESTINO ya existe: se aparta a $PREVIO (para deshacer: devolverlo a su sitio)"
    ejecutar mv -- "$DESTINO" "$PREVIO"
fi

TEMPORAL=""
limpiar() {
    if [ -n "$TEMPORAL" ] && [ -d "$TEMPORAL" ]; then
        rm -rf "$TEMPORAL"
    fi
}
trap limpiar EXIT

if [ "$DRY" -eq 1 ]; then
    echo "[dry-run] TEMPORAL=\$(mktemp -d) ; cp -r pyproject.toml README.md src scripts a \$TEMPORAL"
    echo "[dry-run] python3 -m venv $DESTINO"
    echo "[dry-run] $DESTINO/bin/pip install --no-cache-dir \$TEMPORAL"
    echo "[dry-run] rm -rf \$TEMPORAL"
else
    # Copia aparte: pip como root escribe build/ y *.egg-info junto al codigo y no debe ensuciar el repo.
    TEMPORAL=$(mktemp -d)
    cp -r "$PROYECTO/pyproject.toml" "$PROYECTO/README.md" "$PROYECTO/src" "$PROYECTO/scripts" "$TEMPORAL/"
    find "$TEMPORAL" -name __pycache__ -type d -prune -exec rm -rf {} +
    python3 -m venv "$DESTINO"
    "$DESTINO/bin/pip" install --no-cache-dir "$TEMPORAL"
    rm -rf "$TEMPORAL"
    TEMPORAL=""
fi

# propiedad de root y no escribible por otros (el venv y sus dependencias son de confianza)
ejecutar chown -R root:root "$DESTINO"
ejecutar chmod -R go-w "$DESTINO"

# pip sustituye la primera linea de los script-files por "#!<python del venv>" y descarta los argumentos
# del shebang (el -I de "#!python -I"), asi que se reescribe aqui para recuperar el modo aislado.
SHEBANG="#!$DESTINO/bin/python3 -I"
if [ "$DRY" -eq 1 ]; then
    echo "[dry-run] sed -i '1s|.*|$SHEBANG|' $DESTINO/bin/bastionlx   (solo si la primera linea empieza por #! y es distinta)"
else
    ACTUAL=$(head -1 "$DESTINO/bin/bastionlx")
    case "$ACTUAL" in
        "#!"*) ;;
        *) echo "error: $DESTINO/bin/bastionlx no empieza por #!, no se puede reescribir el shebang" >&2; exit 1 ;;
    esac
    if [ "$ACTUAL" = "$SHEBANG" ]; then
        echo "shebang ya correcto: $SHEBANG (no se hace nada)"
    else
        echo "+ reescribiendo shebang: $ACTUAL -> $SHEBANG"
        sed -i "1s|.*|$SHEBANG|" "$DESTINO/bin/bastionlx" \
            || { echo "error: no se pudo reescribir la primera linea de $DESTINO/bin/bastionlx" >&2; exit 1; }
    fi
fi

# --- envoltorio ---------------------------------------------------------------------------------
echo
echo "== Envoltorio bastionlx-env =="
ejecutar install -m 755 -o root -g root "$DESPLIEGUE/bastionlx-env" "$DESTINO/bin/bastionlx-env"

# --- comprobacion del entrypoint ----------------------------------------------------------------
echo
echo "== Comprobacion del entrypoint =="
if [ "$DRY" -eq 1 ]; then
    echo "[dry-run] head -1 $DESTINO/bin/bastionlx   (debe llevar -I)"
else
    PRIMERA=$(head -1 "$DESTINO/bin/bastionlx")
    echo "$PRIMERA"
    case "$PRIMERA" in
        "#!"*" -I"|"#!"*" -I "*) echo "OK: la primera linea lleva -I (modo aislado)" ;;
        *) echo "error: la primera linea de $DESTINO/bin/bastionlx no lleva -I" >&2; exit 1 ;;
    esac
    "$DESTINO/bin/bastionlx" --help >/dev/null
    echo "OK: bastionlx --help funciona"
fi

echo
if [ "$DRY" -eq 1 ]; then
    echo "Fin del --dry-run: no se ha cambiado nada."
else
    echo "Instalacion terminada. Siguiente: sudo /opt/bastionlx/bin/bastionlx-env init-baseline"
    echo "(se apartaron copias antiguas como $DESTINO.previo-*; borralas cuando todo funcione)"
    echo
    echo "Fase 4 (autenticacion propia), en este orden y sin saltarte ninguno:"
    echo "  1. Desde root directo (su - o consola), con el admin presente y sin grabar la pantalla:"
    echo "         $DESTINO/bin/bastionlx admin-alta USUARIO"
    echo "  2. Probar el login como ese admin: sudo $DESTINO/bin/bastionlx-env login  (y sesion, cambiar-clave)"
    echo "  3. Solo entonces: sudo ./despliegue/03-instalar-sudoers.sh  (el sudoers NO se instala automaticamente)"
    echo "Hasta que haya credenciales y sesion, ningun comando de administracion funciona."
fi
