# Despliegue de bastionlx (Fase 3, bloque 7)

Este directorio ENTREGA ficheros: nada de aqui se ejecuta solo. El alumno los ejecuta a mano, en la VM, con `sudo`.
Modelo final: todo corre como root; los admins son los miembros del grupo del sistema `bastionlx` y usan `sudo`;
el resto de empleados no tienen ningun permiso y solo piden cambios por el buzon (`bastionlx solicitar`).

## Requisitos antes de empezar
1. **Snapshot de la VM.** Es la unica reversion completa de la migracion (borrar la cuenta `bastionlx` no se deshace sola).
2. **Segunda sesion abierta mientras dura el despliegue**: una de admin con `sudo` (usuario `kali`) y una consola de root
   directo (`su -`, `sudo su -` o la consola de la VM). Para los comandos de administracion (`scan`, `aprobar`...) la herramienta
   exige que vengan de `sudo` (variable `SUDO_UID`), que el usuario real este en el grupo `bastionlx` y que tenga sesion
   (`login`); root directo no vale ahi. Al reves, `admin-alta`, `admin-reset`, `admin-desbloquear` y `admin-estado` solo
   valen desde root directo (sin variables `SUDO_*`: `sudo -i` se rechaza).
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
- Desde la Fase 5 pip instala tambien el lanzador de la GUI, `/opt/bastionlx/bin/bastionlx-gui` (otro script-file de `pyproject.toml`), y el guion le reescribe el shebang igual que al otro (`#!/opt/bastionlx/bin/python3 -I`) y comprueba los dos. La GUI se lanza como usuario admin (nunca como root), necesita `python3-tk` y una pantalla, y solo usa `sudo -n -- /opt/bastionlx/bin/bastionlx-env SUBCOMANDO ...`, que ya cubre la regla de `sudoers-bastionlx.example`: no hace falta ampliarla.
- Lanzador de escritorio (bloque 5.7): copia `bastionlx-gui.desktop` a `/usr/share/applications/bastionlx-gui.desktop` y `bastionlx.svg` a `/usr/share/icons/hicolor/scalable/apps/bastionlx.svg` (los dos `root:root` 644, solo si faltan o difieren; con `--dry-run` solo muestra lo que haria). Despues, solo si existen esos programas y sin que su fallo aborte la instalacion, ejecuta `update-desktop-database /usr/share/applications` y `gtk-update-icon-cache -f -t /usr/share/icons/hicolor`; si existe `desktop-file-validate`, valida antes el `.desktop` (solo avisa). No ejecuta la GUI. La entrada `Exec` es la ruta absoluta `/opt/bastionlx/bin/bastionlx-gui`, sin shell ni argumentos.
  - La GUI aparece en el menu de aplicaciones como "bastionlx" (categorias Sistema y Seguridad). Para tenerla tambien en el escritorio: `cp /usr/share/applications/bastionlx-gui.desktop ~/Desktop/` y, si el gestor de archivos lo pide, marcarlo como de confianza (clic derecho, "Permitir lanzar" o `gio set ~/Desktop/bastionlx-gui.desktop metadata::trusted true`).
  - Al lanzarla desde el menu no hay terminal: si falla el arranque (por ejemplo, ejecutada como root), el mensaje sale ademas en una ventana de aviso.
  - Quitarlo: ver la tabla de abajo (`rm` de los dos ficheros y refrescar las cachas).
- El mensaje final recuerda que `init-baseline` exige sesion: primero `admin-alta`, luego iniciar sesion y despues `init-baseline` (por CLI o desde la GUI, pestana Sistema).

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

## Sudoers
**`02-instalar.sh` no crea ningun fichero de sudoers.** Con el despliegue de las Fases 1 a 3 los admins ya tenian `sudo` por su grupo (en Kali, `kali` tiene `sudo ALL`) y no hacia falta ninguna regla; bastionlx decide por si mismo quien es admin (grupo `bastionlx`, `SUDO_UID`, `getgrouplist`). El resto de empleados no necesitan sudo. Desde la Fase 4 hay una regla opcional y restringida, que se instala aparte con `03-instalar-sudoers.sh` (ver mas abajo) despues de dar de alta al admin y probar el login.

## Que se puede deshacer y como
| Paso | Reversible | Como |
|---|---|---|
| 01 a) propiedad y modos de `/var/lib/bastionlx`, mover `env` | Si | `chown bastionlx:bastionlx` y los modos anteriores, `mv /etc/bastionlx/env /var/lib/bastionlx/env` (solo si recreas la cuenta) |
| 01 b) quitar ACL | Si, a mano | `setfacl -m u:bastionlx:r /etc/sudoers` y `setfacl -R -m u:bastionlx:rX /etc/sudoers.d` |
| 01 c) `userdel` | **No** automaticamente | Snapshot, o recrear la cuenta a mano. El home no se borra |
| 01 c) `groupadd` y 01 d) `usermod -aG` | Si | `groupdel bastionlx`; `gpasswd -d USUARIO bastionlx` |
| 02 directorios y configuracion | Si | `rmdir` (los vacios) y borrar `config.toml` si lo creo el guion |
| 02 programa | Si | `rm -rf /opt/bastionlx` y devolver `/opt/bastionlx.previo-FECHA` a `/opt/bastionlx` (la copia antigua no tiene los bloques nuevos) |
| 02 lanzador de escritorio (`.desktop` e icono) | Si | `sudo rm /usr/share/applications/bastionlx-gui.desktop /usr/share/icons/hicolor/scalable/apps/bastionlx.svg`, luego `sudo update-desktop-database /usr/share/applications` y `sudo gtk-update-icon-cache -f -t /usr/share/icons/hicolor` (si existen), y borrar la copia del escritorio `~/Desktop/bastionlx-gui.desktop` si se hizo |
| `fstab-noexec` | Si | `mount -o remount,exec,suid,dev /tmp` o quitar las lineas y reiniciar |

Lo mas seguro es el snapshot previo.

## Advertencias de seguridad
- **Nunca `SETENV` ni `env_keep` para quien no sea admin.** Con `SETENV` un usuario podria inyectar variables en un proceso root. El entrypoint usa Python `-I` como defensa en profundidad (ignora `PYTHONPATH`, el directorio actual y los paquetes del usuario), pero la defensa principal es no dar `SETENV` a nadie. `bastionlx-env` hace innecesario `SETENV` incluso para los admins.
- **La sesion root directa no sirve para los comandos de administracion** (`scan`, `aprobar`...): falta `SUDO_UID` y bastionlx la rechaza; usa `sudo` desde tu cuenta de admin. Solo `admin-alta`, `admin-reset`, `admin-desbloquear` y `admin-estado` se lanzan desde root directo (y se rechazan con `sudo`, incluido `sudo -i`). Limite conocido: `sudo su -` puede aparentar root directo a quien tenga `sudo` general.
- `SUDO_UID` es falsificable por quien ya tiene `sudo ALL`: limite aceptado (quien tiene root puede hacer cualquier cosa).
- Los admins son la raiz de confianza. Mantenlos pocos, con cuenta individual y contrasena fuerte; desde la Fase 4 se autentican ademas con contrasena propia y TOTP.
- Un usuario con `sudo` que **no** este en el grupo `bastionlx` es rechazado y deja un `INTENTO-NO-AUTORIZADO`.
- No guardes la clave SMTP en el repo, en `config.toml` (se rechaza) ni en la linea de comandos. Solo en `/etc/bastionlx/env` (root, 600).
- `noexec` en `/tmp` no sustituye a la cuarentena (que es reactiva); es prevencion complementaria. Aplicalo al final.
- Un usuario local puede llenar el buzon o el disco: usa un sistema de ficheros aparte para `/var/spool/bastionlx` (ver `fstab-noexec.example`).

## Fase 4: autenticacion propia (contrasena y TOTP)
La Fase 4 anade autenticacion propia de la herramienta: contrasena de bastionlx (distinta de la del sistema) mas codigo TOTP de 6 digitos al iniciar sesion con `login`. La sesion caduca a los 15 minutos de inactividad y a las 4 horas como maximo, y va ligada al usuario y a su terminal (modo token, sin terminal, para la futura aplicacion grafica de la Fase 5). **Sin sesion no funciona ningun comando de administracion.** Esto sustituye a lo dicho arriba sobre `sudo` y sobre la sesion root directa; el resto de la Fase 3 no cambia.

### Orden de despliegue seguro
Con la herramienta nueva instalada y SIN credenciales dadas de alta, ningun comando de administracion funciona. Orden (no lo cambies):
1. **Snapshot de la VM y consola de root directo abierta** (`su -` o consola de VirtualBox) por si hay que recuperar.
2. `sudo ./despliegue/02-instalar.sh --dry-run` y luego `sudo ./despliegue/02-instalar.sh`. Crea `/etc/bastionlx/auth` (`root:root` 0700) si no existe; si existe solo avisa de un modo o dueno incorrectos y nunca toca los `.cred` de dentro.
3. **`admin-alta` por cada admin, desde root directo**, con el admin presente y sin grabacion de pantalla: `/opt/bastionlx/bin/bastionlx admin-alta USUARIO`. Pide la contrasena inicial dos veces, muestra el secreto TOTP una sola vez (base32 y URI otpauth) y exige un codigo valido antes de guardar.
4. **Probar `login`** como ese admin (`sudo /opt/bastionlx/bin/bastionlx-env login`, el primer login pide `cambiar-clave`) y las operaciones habituales. Hasta instalar el sudoers, los admins siguen entrando por su `sudo` actual.
5. **Solo entonces**, `sudo ./despliegue/03-instalar-sudoers.sh --dry-run` y `sudo ./despliegue/03-instalar-sudoers.sh`, y, si se decide, quitar el `sudo` general a los admins.
6. `despliegue/PRUEBA-E2E.md`, seccion 12: prueba de punta a punta.

`02-instalar.sh` NO instala el sudoers (no se instala automaticamente): tras una reinstalacion el sudoers que ya hubiera sigue como estaba.

### Politica de contrasena y bloqueo
- Contrasena: solo ASCII imprimible sin espacios, de 12 a 128 caracteres, con al menos 2 mayusculas, 2 minusculas, 2 numeros y 2 caracteres especiales. Sin cambio periodico obligatorio: solo se cambia por perdida o sospecha de compromiso.
- Bloqueo del login: 3 fallos seguidos dan 5 minutos; otros 3 fallos tras esos 5 minutos dan 1 hora, y cada bloqueo posterior tambien 1 hora. Un login correcto lo pone a cero. El mensaje de fallo es siempre `credenciales incorrectas`.
- Sin sesion no funciona ningun comando de administracion. Lo unico que no la exige es `solicitar`, `estado`, `login` y la ayuda (`-h`, `--help`); los `admin-*` solo desde root directo.

### 03-instalar-sudoers.sh y sudoers-bastionlx.example
`sudoers-bastionlx.example` contiene una unica regla: `%bastionlx ALL=(root) NOPASSWD: /opt/bastionlx/bin/bastionlx-env`, sin `SETENV`, sin `env_keep` y sin comodines. `sudo` pasa a ser solo un mecanismo de elevacion hacia ese unico ejecutable (el envoltorio ya carga `/etc/bastionlx/env`). Este guion:
- exige root, que exista el grupo `bastionlx` y al menos un `*.cred` en `/etc/bastionlx/auth` (si no, se niega y explica que hay que hacer `admin-alta` antes);
- valida el ejemplo con `visudo -cf`, lo copia a un temporal oculto de `/etc/sudoers.d/` con modo 0440 `root:root`, lo valida de nuevo y lo mueve a `/etc/sudoers.d/bastionlx` de forma atomica;
- si `/etc/sudoers.d/bastionlx` ya existe y es distinto, muestra la diferencia y se niega salvo con `--reemplazar`; si es identico no hace nada (idempotente). Admite `--dry-run`.

**Los miembros del grupo `bastionlx` no deben tener ademas `sudo` general**: con el, un admin comprometido leeria `/etc/bastionlx/auth` y la base de datos, o se haria root directo con `sudo su -`, y la autenticacion no le protegeria.

### Comandos nuevos
| Comando | Desde donde | Que hace |
|---|---|---|
| `login [--token]` | admin (`sudo`) | contrasena y codigo TOTP por terminal; abre la sesion. `--token`: los lee de stdin e imprime un token una sola vez |
| `logout [--todas]` | admin con sesion | cierra la sesion actual (o todas las del usuario) |
| `sesion` | admin con sesion | usuario, terminal o modo token y tiempo que queda |
| `cambiar-clave` | admin con sesion | cambia la contrasena y cierra todas las sesiones; exige terminal |
| `totp-reiniciar` | admin con sesion | secreto TOTP nuevo y cierra todas las sesiones; exige terminal |
| `admin-alta USUARIO` | root directo | da de alta las credenciales de un admin |
| `admin-reset USUARIO` | root directo | reinicia las credenciales de un admin (cierra sus sesiones y pone a cero los bloqueos) |
| `admin-desbloquear USUARIO` | root directo | levanta un bloqueo de login |
| `admin-estado [USUARIO]` | root directo | credenciales, bloqueo y sesiones; nunca muestra secretos ni hashes |

`login`, `logout` y `sesion` admiten el modo token (`--token-stdin` lee el token de la primera linea de stdin). `cambiar-clave` y `totp-reiniciar` exigen terminal por ahora: es un limite provisional hasta la aplicacion grafica de la Fase 5.

### Recuperacion
- Perdida de contrasena o del movil: `admin-reset USUARIO` desde root directo (el admin presente; secreto nuevo y primer login con `cambiar-clave`).
- Cuenta bloqueada: `admin-desbloquear USUARIO` desde root directo.
- Todos los admins sin credenciales: `admin-reset` desde root directo para cada uno.
- Un sudoers roto: desde la consola de root directo, `rm /etc/sudoers.d/bastionlx`.

### Limites conocidos
- No hay `scan` automatico ni proceso privilegiado permanente: los admins lanzan `scan` a mano y periodicamente.
- Las credenciales viven en el mismo equipo que protegen y las lee root. Con el sudoers restringido los admins no pueden leerlas; con `sudo` general un admin comprometido si, y la autenticacion no le protege.
- La sesion es una ventana: hasta 15 minutos de inactividad (4 horas como maximo) una terminal desatendida puede ejecutar operaciones.
- Quien tenga `sudo` general puede aparentar root directo con `sudo su -`; por eso los admins no deben tener `sudo` general.
- Quien controle la sesion de un admin puede bloquear su `login` con fallos repetidos (denegacion de servicio contra esa cuenta); queda auditado y `admin-desbloquear` lo levanta.
- Perder el movil exige `admin-reset`. Una deriva de reloj de mas de 30 s entre el movil y el equipo hace fallar el codigo.
- El secreto TOTP y la contrasena inicial se muestran o teclean en la consola de root directo con el admin presente y sin grabacion de pantalla.
