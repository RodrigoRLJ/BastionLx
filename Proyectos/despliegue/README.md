# Despliegue de bastionlx (Fase 3, bloque 7)

Este directorio ENTREGA ficheros: nada de aqui se ejecuta solo. El alumno los ejecuta a mano, en la VM, con `sudo`.
Modelo final: todo corre como root; los admins son los miembros del grupo del sistema `bastionlx` y usan `sudo`;
el resto de empleados no tienen ningun permiso y solo piden cambios por el buzon (`bastionlx solicitar`).

## Requisitos antes de empezar
1. **Snapshot de la VM.** Es la unica reversion completa de la migracion (borrar la cuenta `bastionlx` no se deshace sola).
2. **Segunda sesion de admin abierta con `sudo -i`** (usuario `kali`) mientras dura el despliegue. Una sesion root
   directa (`su -`, login como root) sirve para rescatar el sistema, pero **no vale como admin de bastionlx**: la herramienta
   exige que el comando venga de `sudo` (variable `SUDO_UID`) y que el usuario real este en el grupo `bastionlx`.
3. Red para `pip` (instala `psutil` y construye con `setuptools`).
4. El repo en la VM y los guiones ejecutables (si no lo son: `chmod +x despliegue/*.sh`, o lanzalos con `sudo bash ...`).

## Orden exacto de los pasos
1. `sudo ./despliegue/01-migrar-desde-fase2.sh --dry-run kali` : lee el estado y muestra lo que haria. Revisalo.
2. `sudo ./despliegue/01-migrar-desde-fase2.sh kali` : migra (pide escribir `SI` antes de quitar las ACL y antes de borrar la cuenta).
3. `sudo ./despliegue/02-instalar.sh --dry-run` y luego `sudo ./despliegue/02-instalar.sh` : directorios, configuracion, programa y envoltorio.
4. Crear `/etc/bastionlx/env` con los datos del correo (ver abajo) si no lo trajo la migracion.
5. `sudo /opt/bastionlx/bin/bastionlx-env init-baseline` : captura la baseline con el sistema ya preparado
   (asi lo cambiado en grupos y sudoers entra en ella y no salta `SUDO-NOPASSWD-ALL`).
6. `despliegue/PRUEBA-E2E.md` : prueba de punta a punta.
7. Cuando todo funcione y solo entonces: `fstab-noexec.example` (montar `/tmp`, `/var/tmp` y `/dev/shm` con `noexec`).

Admins: pasa todas las cuentas de admin como argumentos del paso 1 (`... 01-migrar-desde-fase2.sh kali ana luis`).
Se pueden anadir mas despues con `sudo usermod -aG bastionlx NOMBRE`.

## Que hace cada guion
### 01-migrar-desde-fase2.sh
Orden del plan (2.3), cada paso comprueba antes el estado y se salta si ya esta hecho:
- **a)** `/var/lib/bastionlx` a `root:root` 700; `bastionlx.db` y `auditoria.log` a `root:root` 600; el fichero `env` se mueve a `/etc/bastionlx/env` (`root:root` 600).
- **b)** `setfacl -R -b /etc/sudoers /etc/sudoers.d` (quita las ACL de lectura que tenia la cuenta `bastionlx`). Pide confirmacion.
- **c)** `userdel bastionlx` (sin `-r`) y DESPUES `groupadd bastionlx`. Si el grupo se creara antes, `userdel` podria llevarselo. Pide confirmacion.
- **d)** `usermod -aG bastionlx ADMIN` para cada admin pasado como argumento.

Opciones: `--dry-run` solo imprime. Aborta si no es root, si un admin no existe o si quedan procesos de `bastionlx`.
No contiene secretos y nunca imprime el contenido de `env`.

### 02-instalar.sh
- Directorios (root): `/var/lib/bastionlx` 700; `/var/spool/bastionlx` 755; `pendientes` **1733** (sticky, cualquiera deja ficheros pero no lista ni borra los ajenos); `trabajo` 700; `cuarentena` 700; `estado` 755; `/etc/bastionlx` 755.
- `/etc/bastionlx/config.toml` (644, root): se copia de `config.toml.example` solo si no existe; si existe no se toca el contenido.
- Programa: aparta el `/opt/bastionlx` antiguo a `/opt/bastionlx.previo-FECHA`, crea un venv nuevo con `python3 -m venv` e instala con `pip install` del proyecto **sin `-e`**, desde una copia temporal (`pyproject.toml`, `README.md`, `src/`, `scripts/`) para que `pip` como root no deje ficheros de root en el repo; borra el temporal con `rm -rf` al final. `/opt/bastionlx` queda de root y sin escritura para otros.
- Reescribe la primera linea de `/opt/bastionlx/bin/bastionlx` a `#!/opt/bastionlx/bin/python3 -I`: `pip` sustituye el shebang `#!python -I` por la ruta del python del venv y descarta el `-I`. Es idempotente (si ya es correcta, no hace nada).
- Comprueba con `head -1 /opt/bastionlx/bin/bastionlx` que el entrypoint lleva `-I` y lo muestra; si no, falla. A mano: `head -1 /opt/bastionlx/bin/bastionlx` debe dar `#!/opt/bastionlx/bin/python3 -I`.
- Cuando todo funcione, borra las copias antiguas: `sudo rm -rf /opt/bastionlx.previo-FECHA`.
- Instala `bastionlx-env` en `/opt/bastionlx/bin/bastionlx-env` (root:root 755).

### bastionlx-env
Envoltorio de shell: comprueba que `/etc/bastionlx/env` es `root:root` 600 (si no, aborta con un error claro), lo carga con `set -a` y `.`, y hace `exec /opt/bastionlx/bin/bastionlx "$@"`. Nunca imprime el contenido. Asi el correo funciona bajo `sudo` **sin `SETENV` ni `env_keep`**:

    sudo /opt/bastionlx/bin/bastionlx-env scan

Formato de `/etc/bastionlx/env`: lineas `NOMBRE=valor` (ver `env.example`; valores con espacios o simbolos, entre comillas simples). Crealo asi:

    sudo install -m 600 -o root -g root /dev/null /etc/bastionlx/env
    sudo -e /etc/bastionlx/env

### Otros ficheros
- `config.toml.example`: solo ajustes sin secretos (`grupo_admin`, `plazo_incierta_minutos`, `email`, `syslog`).
- `env.example`: solo nombres de variables y valores falsos (`CAMBIAR`).
- `fstab-noexec.example`: lineas para `noexec,nosuid,nodev` y como probarlas con `mount -o remount` sin reiniciar. Tambien sugiere un sistema de ficheros aparte para el buzon (limite de disco).

## Uso diario (rutas completas)
El programa vive en `/opt/bastionlx/bin`, que no esta en el `PATH` ni en el `secure_path` de sudo. Usa rutas completas:
- Empleado sin permisos: `/opt/bastionlx/bin/bastionlx solicitar /usr/sbin/usermod -aG sudo juan` y `/opt/bastionlx/bin/bastionlx estado`.
- Admin con correo: `sudo /opt/bastionlx/bin/bastionlx-env scan` (o cualquier otro subcomando de administracion).
- Admin sin correo: `sudo /opt/bastionlx/bin/bastionlx ...`.

## Sudoers: no hace falta ninguna regla
**Este despliegue no crea ningun fichero de sudoers.** Los admins ya tienen `sudo` por su grupo (en Kali, `kali` tiene `sudo ALL`); bastionlx decide por si mismo quien es admin (grupo `bastionlx`, `SUDO_UID`, `getgrouplist`). El resto de empleados no necesitan sudo.

## Que se puede deshacer y como
| Paso | Reversible | Como |
|---|---|---|
| 01 a) propiedad y modos de `/var/lib/bastionlx`, mover `env` | Si | `chown bastionlx:bastionlx` y los modos anteriores, `mv /etc/bastionlx/env /var/lib/bastionlx/env` (solo si recreas la cuenta) |
| 01 b) quitar ACL | Si, a mano | `setfacl -m u:bastionlx:r /etc/sudoers` y `setfacl -R -m u:bastionlx:rX /etc/sudoers.d` |
| 01 c) `userdel` | **No** automaticamente | Snapshot, o recrear la cuenta a mano. El home no se borra |
| 01 c) `groupadd` y 01 d) `usermod -aG` | Si | `groupdel bastionlx`; `gpasswd -d USUARIO bastionlx` |
| 02 directorios y configuracion | Si | `rmdir` (los vacios) y borrar `config.toml` si lo creo el guion |
| 02 programa | Si | `rm -rf /opt/bastionlx` y devolver `/opt/bastionlx.previo-FECHA` a `/opt/bastionlx` (la copia antigua no tiene los bloques nuevos) |
| `fstab-noexec` | Si | `mount -o remount,exec,suid,dev /tmp` o quitar las lineas y reiniciar |

Lo mas seguro es el snapshot previo.

## Advertencias de seguridad
- **Nunca `SETENV` ni `env_keep` para quien no sea admin.** Con `SETENV` un usuario podria inyectar variables en un proceso root. El entrypoint usa Python `-I` como defensa en profundidad (ignora `PYTHONPATH`, el directorio actual y los paquetes del usuario), pero la defensa principal es no dar `SETENV` a nadie. `bastionlx-env` hace innecesario `SETENV` incluso para los admins.
- **La sesion root directa no sirve como admin** (`su -`, login como root): falta `SUDO_UID` y bastionlx la rechaza. Usa `sudo -i` desde tu cuenta.
- `SUDO_UID` es falsificable por quien ya tiene `sudo ALL`: limite aceptado (quien tiene root puede hacer cualquier cosa).
- Los admins son la raiz de confianza. Mantenlos pocos, con cuenta individual y contrasena fuerte; la Fase 4 anadira su TOTP.
- Un usuario con `sudo` que **no** este en el grupo `bastionlx` es rechazado y deja un `INTENTO-NO-AUTORIZADO`.
- No guardes la clave SMTP en el repo, en `config.toml` (se rechaza) ni en la linea de comandos. Solo en `/etc/bastionlx/env` (root, 600).
- `noexec` en `/tmp` no sustituye a la cuarentena (que es reactiva); es prevencion complementaria. Aplicalo al final.
- Un usuario local puede llenar el buzon o el disco: usa un sistema de ficheros aparte para `/var/spool/bastionlx` (ver `fstab-noexec.example`).
