#!/bin/bash
# Migracion del despliegue de la Fase 2 (cuenta de usuario "bastionlx" + ACL de sudoers) al modelo final
# de la Fase 3: todo corre como root y "bastionlx" pasa a ser el GRUPO de los admins (plan 2.3).
# Se ejecuta A MANO en la VM, como root:
#
#     sudo ./01-migrar-desde-fase2.sh --dry-run ADMIN [ADMIN...]     # solo muestra lo que haria
#     sudo ./01-migrar-desde-fase2.sh ADMIN [ADMIN...]               # lo hace, pidiendo confirmacion
#
# Orden EXACTO (no lo cambies):
#   a) chown root:root y modos de /var/lib/bastionlx; mover el fichero env a /etc/bastionlx/env
#   b) quitar las ACL de /etc/sudoers y /etc/sudoers.d (setfacl -R -b)
#   c) borrar la cuenta bastionlx (userdel) y DESPUES crear el grupo (groupadd): si el grupo se creara
#      antes, userdel podria llevarselo
#   d) anadir a cada admin al grupo (usermod -aG)
#
# Es idempotente: cada paso comprueba el estado y se salta si ya esta hecho. No contiene secretos.
set -eu

CUENTA=bastionlx
GRUPO=bastionlx
DIR_DATOS=/var/lib/bastionlx
DIR_ETC=/etc/bastionlx
ENTORNO_VIEJO=$DIR_DATOS/env
ENTORNO_NUEVO=$DIR_ETC/env

DRY=0
ADMINS=()

uso() {
    echo "Uso: $0 [--dry-run] ADMIN [ADMIN...]"
    echo "  --dry-run  solo imprime lo que haria, no cambia nada"
    echo "  ADMIN      cuenta existente que pasara a ser admin de bastionlx (miembro del grupo $GRUPO)"
}

for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY=1 ;;
        -h|--help) uso; exit 0 ;;
        -*) echo "error: opcion desconocida: $arg" >&2; uso >&2; exit 1 ;;
        *) ADMINS+=("$arg") ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "error: este guion debe ejecutarse como root (sudo $0 ...)" >&2
    exit 1
fi

# Ejecuta un comando, o solo lo imprime con --dry-run.
ejecutar() {
    if [ "$DRY" -eq 1 ]; then
        echo "[dry-run] $*"
    else
        echo "+ $*"
        "$@"
    fi
}

# Pide confirmacion antes de un paso destructivo. En --dry-run no pregunta. Sin terminal, aborta.
confirmar() {
    [ "$DRY" -eq 1 ] && return 0
    echo
    echo "ATENCION: $1"
    printf 'Escribe SI para continuar: '
    local resp=""
    read -r resp || resp=""
    if [ "$resp" != "SI" ]; then
        echo "Cancelado: no se ha hecho este paso ni los siguientes." >&2
        exit 1
    fi
}

# Propietario:grupo y modo de una ruta, p. ej. "root:root 600".
estado_de() {
    stat -c '%U:%G %a' "$1"
}

# Deja una ruta con propietario y modo dados, solo si no los tiene ya.
ajustar() {
    local ruta=$1 propietario=$2 modo=$3
    if [ ! -e "$ruta" ]; then
        echo "- $ruta no existe: nada que ajustar"
        return 0
    fi
    if [ "$(estado_de "$ruta")" = "$propietario $modo" ]; then
        echo "= $ruta ya es $propietario $modo"
        return 0
    fi
    ejecutar chown "$propietario" "$ruta"
    ejecutar chmod "$modo" "$ruta"
}

# --- comprobaciones previas (no cambian nada) ---------------------------------------------------

regex_nombre='^[a-z_][a-z0-9_-]{0,31}$'
for a in "${ADMINS[@]+"${ADMINS[@]}"}"; do
    if ! [[ $a =~ $regex_nombre ]]; then
        echo "error: nombre de admin no valido: $a" >&2
        exit 1
    fi
    if [ "$a" = root ] || [ "$a" = "$CUENTA" ]; then
        echo "error: $a no puede ser admin (root no vale como admin y la cuenta $CUENTA se va a borrar)" >&2
        exit 1
    fi
    if ! id "$a" >/dev/null 2>&1; then
        echo "error: el usuario $a no existe" >&2
        exit 1
    fi
done
if [ "${#ADMINS[@]}" -eq 0 ]; then
    echo "aviso: no has indicado ningun admin. Sin admins en el grupo $GRUPO bastionlx niega todo." >&2
fi

for orden in getent stat find; do
    command -v "$orden" >/dev/null 2>&1 || { echo "error: falta el comando $orden" >&2; exit 1; }
done

[ "$DRY" -eq 1 ] && echo "== MODO --dry-run: no se cambia nada =="

# --- a) /var/lib/bastionlx a root y env a /etc/bastionlx -----------------------------------------
echo
echo "== a) Propiedad y modos de $DIR_DATOS =="
if [ -d "$DIR_DATOS" ]; then
    ajustar "$DIR_DATOS" root:root 700
    ajustar "$DIR_DATOS/bastionlx.db" root:root 600
    ajustar "$DIR_DATOS/auditoria.log" root:root 600
    # ficheros auxiliares de SQLite, si existen
    for extra in "$DIR_DATOS"/bastionlx.db-wal "$DIR_DATOS"/bastionlx.db-shm "$DIR_DATOS"/bastionlx.db-journal; do
        [ -e "$extra" ] && ajustar "$extra" root:root 600
    done
else
    echo "- $DIR_DATOS no existe: nada que migrar (lo creara 02-instalar.sh)"
fi

if [ -e "$ENTORNO_VIEJO" ] || [ -L "$ENTORNO_VIEJO" ]; then
    if [ -e "$ENTORNO_NUEVO" ]; then
        echo "error: existen $ENTORNO_VIEJO y $ENTORNO_NUEVO. Revisalos a mano y borra el sobrante." >&2
        exit 1
    fi
    if [ -L "$ENTORNO_VIEJO" ] || [ ! -f "$ENTORNO_VIEJO" ]; then
        echo "error: $ENTORNO_VIEJO no es un fichero regular" >&2
        exit 1
    fi
    if [ -d "$DIR_ETC" ]; then
        ajustar "$DIR_ETC" root:root 755
    else
        ejecutar install -d -m 755 -o root -g root "$DIR_ETC"
    fi
    ajustar "$ENTORNO_VIEJO" root:root 600
    ejecutar mv -- "$ENTORNO_VIEJO" "$ENTORNO_NUEVO"
elif [ -e "$ENTORNO_NUEVO" ]; then
    echo "= el fichero de entorno ya esta en $ENTORNO_NUEVO"
    ajustar "$ENTORNO_NUEVO" root:root 600
else
    echo "- no hay fichero de entorno (el correo no funcionara hasta crear $ENTORNO_NUEVO, ver env.example)"
fi

# --- b) quitar las ACL de sudoers ---------------------------------------------------------------
echo
echo "== b) ACL de /etc/sudoers y /etc/sudoers.d =="
if ! command -v getfacl >/dev/null 2>&1 || ! command -v setfacl >/dev/null 2>&1; then
    echo "- getfacl/setfacl no estan instalados: no puede haber ACL que quitar"
else
    # entradas con nombre (user:NOMBRE: o group:NOMBRE:), tambien por defecto; las basicas llevan nombre vacio
    if { getfacl -p -R /etc/sudoers /etc/sudoers.d 2>/dev/null || true; } | grep -Eq '^(default:)?(user|group):[^:]+:'; then
        confirmar "se van a QUITAR todas las ACL de /etc/sudoers y /etc/sudoers.d (setfacl -R -b). Los permisos normales no cambian."
        ejecutar setfacl -R -b /etc/sudoers /etc/sudoers.d
    else
        echo "= no hay ACL con nombre en /etc/sudoers ni /etc/sudoers.d"
    fi
fi

# --- c) borrar la cuenta bastionlx y DESPUES crear el grupo -------------------------------------
echo
echo "== c) Cuenta $CUENTA y grupo $GRUPO =="
BORRADA_EN_DRY=0
if getent passwd "$CUENTA" >/dev/null; then
    if pgrep -u "$CUENTA" >/dev/null 2>&1; then
        echo "error: hay procesos de $CUENTA en marcha (cierra su sesion y vuelve a ejecutar):" >&2
        pgrep -u "$CUENTA" -a >&2 || true
        exit 1
    fi
    huerfanos=$(find /etc /opt /var /usr/local -xdev -user "$CUENTA" -print -quit 2>/dev/null || true)
    if [ -n "$huerfanos" ]; then
        echo "aviso: quedan ficheros de $CUENTA (p. ej. $huerfanos); pasaran a un uid sin cuenta." >&2
        echo "       Revisalos con: find / -xdev -user $CUENTA   (no se borra el home de la cuenta)" >&2
    fi
    confirmar "se va a BORRAR la cuenta de usuario $CUENTA (userdel, sin -r: el home no se borra). Deshacerlo exige recrearla a mano."
    ejecutar userdel "$CUENTA"
    BORRADA_EN_DRY=$DRY
else
    echo "= la cuenta $CUENTA ya no existe"
fi

if getent group "$GRUPO" >/dev/null && [ "$BORRADA_EN_DRY" -eq 0 ]; then
    echo "= el grupo $GRUPO ya existe"
else
    if [ "$BORRADA_EN_DRY" -eq 1 ]; then
        echo "(userdel suele llevarse el grupo primario; si sigue existiendo, groupadd se saltaria)"
    fi
    ejecutar groupadd "$GRUPO"
fi

# --- d) anadir los admins al grupo --------------------------------------------------------------
echo
echo "== d) Admins en el grupo $GRUPO =="
for a in "${ADMINS[@]+"${ADMINS[@]}"}"; do
    if id -nG "$a" | tr ' ' '\n' | grep -qx "$GRUPO"; then
        echo "= $a ya pertenece a $GRUPO"
    else
        ejecutar usermod -aG "$GRUPO" "$a"
    fi
done

echo
if [ "$DRY" -eq 1 ]; then
    echo "Fin del --dry-run: no se ha cambiado nada."
else
    echo "Migracion terminada. Comprueba:  getent group $GRUPO ; ls -ld $DIR_DATOS ; ls -l $DIR_DATOS"
    echo "Siguiente paso: ./02-instalar.sh --dry-run  y despues ./02-instalar.sh"
fi
