#!/bin/bash
# Instalacion del sudoers restringido de la Fase 4 (plan 2.1 y 6). Se ejecuta A MANO en la VM, como root, y SOLO
# despues de dar de alta las credenciales de los admins (admin-alta desde root directo) y probar el login:
#
#     sudo ./03-instalar-sudoers.sh --dry-run     # solo comprueba y muestra lo que haria
#     sudo ./03-instalar-sudoers.sh               # instala /etc/sudoers.d/bastionlx
#     sudo ./03-instalar-sudoers.sh --reemplazar  # sustituye un /etc/sudoers.d/bastionlx distinto (tras mostrar la diferencia)
#
# 02-instalar.sh NO llama a este guion: el sudoers no se reinstala solo. Es idempotente: si el fichero ya es
# identico, no hace nada. Un fichero existente y distinto no se sobrescribe sin --reemplazar. Ten abierta una
# consola de root directo por si algo sale mal.
set -euo pipefail

umask 077

PROYECTO=$(cd "$(dirname "$0")/.." && pwd)
EJEMPLO=$PROYECTO/despliegue/sudoers-bastionlx.example
DIR_SUDOERS=/etc/sudoers.d
DESTINO=$DIR_SUDOERS/bastionlx
DIR_AUTH=/etc/bastionlx/auth
GRUPO=bastionlx
DRY=0
REEMPLAZAR=0

uso() {
    echo "Uso: $0 [--dry-run] [--reemplazar]"
    echo "  --dry-run     solo comprueba y muestra lo que haria, no cambia nada"
    echo "  --reemplazar  permite sustituir un $DESTINO existente que sea distinto"
}

for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY=1 ;;
        --reemplazar) REEMPLAZAR=1 ;;
        -h|--help) uso; exit 0 ;;
        *) echo "error: argumento desconocido: $arg" >&2; uso >&2; exit 1 ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "error: este guion debe ejecutarse como root (sudo $0 ...)" >&2
    exit 1
fi

TEMPORAL=""
limpiar() {
    if [ -n "$TEMPORAL" ] && [ -e "$TEMPORAL" ]; then
        rm -f -- "$TEMPORAL"
    fi
}
trap limpiar EXIT

# --- comprobaciones previas (no cambian nada) ---------------------------------------------------
for orden in visudo install stat mktemp cmp diff getent mv; do
    command -v "$orden" >/dev/null 2>&1 || { echo "error: falta el comando $orden" >&2; exit 1; }
done
[ -f "$EJEMPLO" ] || { echo "error: falta $EJEMPLO" >&2; exit 1; }
[ -d "$DIR_SUDOERS" ] || { echo "error: no existe $DIR_SUDOERS" >&2; exit 1; }
[ "$DRY" -eq 1 ] && echo "== MODO --dry-run: no se cambia nada =="

if ! getent group "$GRUPO" >/dev/null; then
    echo "error: el grupo $GRUPO no existe (ejecuta antes 01-migrar-desde-fase2.sh o crealo con groupadd)" >&2
    exit 1
fi

# al menos un fichero de credenciales: sin credenciales y con este sudoers los admins se quedarian sin acceso util
HAY_CRED=0
if [ -d "$DIR_AUTH" ]; then
    for f in "$DIR_AUTH"/*.cred; do
        if [ -f "$f" ]; then
            HAY_CRED=1
            break
        fi
    done
fi
if [ "$HAY_CRED" -ne 1 ]; then
    echo "error: no hay ningun fichero de credenciales en $DIR_AUTH." >&2
    echo "       Hay que hacer antes admin-alta (desde root directo, con el admin presente) y probar el login:" >&2
    echo "           /opt/bastionlx/bin/bastionlx admin-alta USUARIO" >&2
    echo "       Despues vuelve a ejecutar este guion." >&2
    exit 1
fi

echo
echo "== Validacion del fichero de ejemplo =="
visudo -cf "$EJEMPLO" >/dev/null || { echo "error: visudo -cf rechaza $EJEMPLO" >&2; exit 1; }
echo "OK: visudo -cf acepta $EJEMPLO"

# --- fichero existente --------------------------------------------------------------------------
echo
echo "== Destino $DESTINO =="
if [ -e "$DESTINO" ] || [ -L "$DESTINO" ]; then
    if [ -L "$DESTINO" ] || [ ! -f "$DESTINO" ]; then
        echo "error: $DESTINO existe y no es un fichero regular: revisalo a mano" >&2
        exit 1
    fi
    if cmp -s "$EJEMPLO" "$DESTINO"; then
        echo "= $DESTINO ya es identico al ejemplo"
        ACTUAL=$(stat -c '%U:%G %a' "$DESTINO")
        if [ "$ACTUAL" != "root:root 440" ]; then
            echo "~ $DESTINO era $ACTUAL: se corrige a root:root 440 (contenido intacto)"
            if [ "$DRY" -eq 1 ]; then
                echo "[dry-run] chown root:root $DESTINO ; chmod 0440 $DESTINO"
            else
                chown root:root "$DESTINO"
                chmod 0440 "$DESTINO"
            fi
        fi
        echo "Nada que instalar."
        exit 0
    fi
    echo "aviso: $DESTINO ya existe y es DISTINTO del ejemplo. Diferencia (existente -> ejemplo):" >&2
    diff -u "$DESTINO" "$EJEMPLO" >&2 || true
    if [ "$REEMPLAZAR" -ne 1 ]; then
        echo "error: no se sobrescribe. Revisa la diferencia y, si quieres sustituirlo, vuelve a ejecutar con --reemplazar" >&2
        exit 1
    fi
    echo "~ --reemplazar: se sustituira $DESTINO"
fi

# --- instalacion atomica ------------------------------------------------------------------------
echo
echo "== Instalacion =="
if [ "$DRY" -eq 1 ]; then
    echo "[dry-run] TEMPORAL=\$(mktemp $DIR_SUDOERS/.bastionlx.XXXXXX)"
    echo "[dry-run] install -m 0440 -o root -g root $EJEMPLO \$TEMPORAL"
    echo "[dry-run] visudo -cf \$TEMPORAL"
    echo "[dry-run] mv -f \$TEMPORAL $DESTINO   (atomico: mismo directorio)"
    echo
    echo "Fin del --dry-run: no se ha cambiado nada."
    exit 0
fi

# el temporal va en el mismo directorio para que mv sea un rename atomico; sudo ignora los ficheros que
# empiezan por punto en /etc/sudoers.d, asi que el temporal nunca se interpreta como regla
TEMPORAL=$(mktemp "$DIR_SUDOERS/.bastionlx.XXXXXX")
install -m 0440 -o root -g root "$EJEMPLO" "$TEMPORAL"
visudo -cf "$TEMPORAL" >/dev/null || { echo "error: visudo -cf rechaza la copia $TEMPORAL: no se instala" >&2; exit 1; }
echo "OK: visudo -cf acepta la copia temporal"
mv -f -- "$TEMPORAL" "$DESTINO"
TEMPORAL=""

ESTADO=$(stat -c '%U:%G %a' "$DESTINO")
if [ "$ESTADO" != "root:root 440" ]; then
    echo "error: $DESTINO quedo como $ESTADO, se esperaba root:root 440" >&2
    exit 1
fi
visudo -c >/dev/null || { echo "error: visudo -c rechaza la configuracion global tras instalar" >&2; exit 1; }
echo "OK: $DESTINO instalado (root:root 440) y la configuracion de sudo es valida"
echo
echo "Siguiente: quita el sudo general a los admins de bastionlx (si se decide) y prueba, como un admin:"
echo "    sudo /opt/bastionlx/bin/bastionlx-env sesion"
echo "    sudo cat /etc/bastionlx/auth/USUARIO.cred     (debe fallar)"
