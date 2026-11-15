# bastionlx
Herramienta forense rutinaria y bastionado activo para sistemas Linux criticos. Diseno en MemoriaProyecto.md.

## Estado
- Fase 1 (MVP forense de solo lectura) y Fase 2 (alertas por syslog y correo, log de auditoria con cadena de hashes): completas.
- Fase 3 (bastionado activo, plan en `docs/plan-fase3-v4.md`): bloques 1 a 5 y 7 hechos (solicitudes, catalogo, buzon, zona de administracion, efectos esperados y `OP-SIN-APROBAR`, despliegue). Pendiente: bloque 6 (cuarentena de procesos con `liberar` y `terminar`).

## Instalacion y uso
Modelo: todo corre como root. Los admins son los miembros del grupo del sistema `bastionlx` y usan `sudo`; el resto de empleados no tienen permisos y piden cambios por un buzon de ficheros. Rutas fijas: `/opt/bastionlx` (programa), `/etc/bastionlx/config.toml` y `/etc/bastionlx/env`, `/var/lib/bastionlx/` (base de datos y log), `/var/spool/bastionlx/` (buzon).

Instalacion paso a paso, guiones y reversion: **`despliegue/README.md`** (migracion desde la Fase 2 en `01-migrar-desde-fase2.sh`, instalacion en `02-instalar.sh`) y prueba de punta a punta en `despliegue/PRUEBA-E2E.md`. Resumen de uso con rutas completas:

    # empleado sin permisos
    /opt/bastionlx/bin/bastionlx solicitar /usr/sbin/usermod -aG sudo juan
    /opt/bastionlx/bin/bastionlx estado

    # admin (miembro del grupo bastionlx), con correo de alertas
    sudo /opt/bastionlx/bin/bastionlx-env init-baseline
    sudo /opt/bastionlx/bin/bastionlx-env scan
    sudo /opt/bastionlx/bin/bastionlx-env pendientes

### Comandos
| Comando | Quien | Que hace |
|---|---|---|
| `solicitar RUTA [ARGS...]` | cualquier usuario (sin sudo) | valida contra el catalogo y deja la peticion en el buzon |
| `estado` | cualquier usuario (sin sudo) | muestra el estado de sus propias solicitudes |
| `pendientes` | admin | ingiere el buzon y lista las pendientes |
| `ver ID` | admin | detalle de una solicitud |
| `aprobar ID` | admin | aprueba y ejecuta la operacion como root |
| `rechazar ID [--motivo TEXTO]` | admin | rechaza una pendiente |
| `resolver ID --ejecutada\|--no-ejecutada` | admin | resuelve una solicitud `incierta` |
| `revisar` | admin | pasa a `incierta` las ejecuciones colgadas y lista las inciertas |
| `liberar ID` | admin | reanuda (`SIGCONT`) un proceso en cuarentena |
| `terminar ID` | admin | mata (`SIGKILL`) un proceso en cuarentena; no se deshace |
| `init-baseline` | admin | captura el estado actual como baseline |
| `scan` | admin | compara el estado actual con la baseline |
| `show [hallazgos\|baseline]` | admin | muestra los ultimos hallazgos o la baseline |
| `verificar-auditoria` | admin | verifica la cadena de hashes del log |

El correo de alertas bajo `sudo` se consigue lanzando los subcomandos de admin con `sudo /opt/bastionlx/bin/bastionlx-env ...` (carga `/etc/bastionlx/env`, que debe ser `root:root` 600). No hace falta `SETENV` ni `env_keep` en sudoers y no debe darse a nadie que no sea admin. Una sesion root directa (`su -`) no vale como admin; `sudo -i` si.

## Requisitos para la Fase 3
- Bloquear la ejecucion de procesos sospechosos hasta confirmacion explicita del usuario: cubierto solo en parte, de forma reactiva, por la cuarentena de procesos (ver mas abajo; complemento preventivo: `noexec` en `/tmp`, ver `despliegue/fstab-noexec.example`).

## Codigos de salida
`scan` e `init-baseline` devuelven (prioridad 1 > 3 > 6 > 4 > 2 > 0):

| Codigo | Significado |
|---|---|
| 0 | Sin desviaciones y verificacion completa |
| 1 | Error de uso (p. ej. no hay baseline) |
| 2 | Hallazgos sospechosos y ninguno critico |
| 3 | Al menos un hallazgo critico |
| 4 | Algun collector registro errores (p. ej. permiso denegado en sudoers) y no hay criticos: verificacion incompleta |
| 6 | Solo `scan`: no se pudo escribir el log de auditoria. Prevalece sobre 4, 2 y 0, pero un hallazgo critico (3) lo supera; en ese caso el aviso de auditoria se imprime igualmente por stderr. Los hallazgos se imprimen y notifican igualmente |

`verificar-auditoria` (lee `/var/lib/bastionlx/auditoria.log`; las opciones `--db`, `--config` y `--log` ya no existen, las rutas son fijas en `bastionlx/rutas.py`) devuelve 0 si la cadena de hashes del log de auditoria es integra, 5 si esta rota (tambien con bytes no UTF-8 o lineas corruptas; indica la primera linea afectada y el motivo) y 1 si el log no existe o no se puede leer (p. ej. sin permisos; se imprime la ruta y el motivo por stderr, sin traceback).
### Zona de administracion (Fase 3)
`init-baseline`, `scan`, `show`, `verificar-auditoria`, `pendientes`, `ver`, `aprobar`, `rechazar`, `resolver`, `revisar`, `liberar` y `terminar` solo los puede lanzar un admin: `sudo bastionlx ...` (euid y uid real 0) desde su propia cuenta (`SUDO_UID` presente; `sudo -i` vale, una sesion root directa con `su -` o login como root **no**), y el usuario de `SUDO_UID` debe pertenecer al grupo `[bastionlx] grupo_admin` (por defecto `bastionlx`; comprobado con `os.getgrouplist`, asi que cuenta el grupo primario). Si `grupo_admin` esta vacio o el grupo no existe, se niega todo. Si no es admin: mensaje por stderr, codigo 1 y un `INTENTO-NO-AUTORIZADO` (quien y que comando) por syslog y, como mucho una vez cada 5 minutos por uid, en el log de auditoria (los repetidos solo van a syslog, con contador), como mejor esfuerzo. `solicitar` y `estado` no exigen privilegios. Limite aceptado: quien ya tiene `sudo ALL` puede falsificar `SUDO_UID`.

- `ver ID`: id, tipo, solicitante, severidad, estado, creada, argv (saneado) y hash_argv.
- `aprobar ID`: revalida el argv con el catalogo y su sha256, audita el paso a `ejecutando` (si no se puede escribir el log **no se ejecuta** y la solicitud sigue pendiente), lo marca de forma atomica (una pendiente de mas de 7 dias no se aprueba) y ejecuta el comando como root sin shell, con `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LANG=C.UTF-8`, sin stdin y con timeout de 120 s. stdout y stderr se guardan acotados (2 KiB cada uno) y saneados. Si el admin aprueba su propia solicitud se registra `AUTOAPROBADA` (critico) y se notifica; no se bloquea. `decidida_por` es la cuenta del admin (`SUDO_USER`).
- `rechazar ID [--motivo TEXTO]`: pendiente -> rechazada (motivo saneado, maximo 200 caracteres).
- `resolver ID --ejecutada|--no-ejecutada`: solo desde `incierta`; pasa a `ejecutada` o `fallida`. Exige exactamente una de las dos opciones.
- `revisar`: pasa a `incierta` las solicitudes que llevan en `ejecutando` mas de `[bastionlx] plazo_incierta_minutos` (por defecto 10, minimo 3), lo audita (`SOLICITUD-INCIERTA`, sospechoso) y notifica, y lista las inciertas pendientes de resolver.

Cada transicion queda en el log de auditoria y se notifica por los canales activos (syslog, email). `rechazar` y `resolver` tambien son fail-closed: sin log no cambian nada.

| Codigo (`ver`, `aprobar`, `rechazar`, `resolver`, `revisar`, `liberar`, `terminar`) | Significado |
|---|---|
| 0 | Correcto (en `aprobar`: ejecutada, codigo de salida 0; en `liberar` y `terminar`: senal enviada) |
| 7 | Tambien en `liberar` y `terminar`: la solicitud acaba `fallida` porque el PID ya no coincide (o el proceso ya no existe) |
| 1 | Error de uso, no admin, solicitud inexistente, estado incorrecto, o fallo de auditoria antes de ejecutar/cambiar |
| 7 | Solo `aprobar`: se ejecuto y termino con codigo distinto de 0 (`fallida`) |
| 8 | Solo `aprobar`: timeout o error durante la ejecucion (`incierta`: puede haber dejado estado parcial; revisar y `resolver`) |

Los errores de uso del CLI (opciones o argumentos invalidos) salen con 1 en todos los subcomandos.

`scan` imprime `Verificacion incompleta: <fuentes no leidas>` en lugar de `Sin desviaciones.` si hubo errores. `init-baseline` guarda la baseline igualmente, avisa de que es incompleta y sale con 4.

Lo que un admin aprueba y bastionlx ejecuta (`aprobar`) no salta en `scan`: sus hallazgos salen como `normal` con `(autorizado: #ID)` (se registran en el log como `AUTORIZADO`, no se notifican) y solo las claves afectadas (usuarios y grupos) pasan a la baseline (`BASELINE-RECONCILIADA`). El efecto vale una vez y 7 dias. Un cambio de usuarios o grupos hecho por fuera de bastionlx da ademas un `OP-SIN-APROBAR` critico por usuario o grupo (salida 3). La baseline completa solo la regenera `init-baseline`, que ademas descarta los efectos pendientes.

## Cuarentena de procesos

**Desactivada por defecto.** Con la cuarentena inactiva `scan` solo avisa, como siempre. Para activarla, en `/etc/bastionlx/config.toml`:

    [cuarentena]
    activa = true
    tope_por_scan = 5      # por defecto 5, minimo 1

Con ella activa, cuando `scan` detecta `PROC-EXE-TMP` o `PROC-EXE-BORRADO` crea una solicitud de tipo `proceso` **por PID** (solicitante `sistema`, uid 0; guarda pid, nombre, exe, cmdline saneada, usuario, `create_time` y regla), suspende el proceso con `SIGSTOP`, lo audita (`PROCESO-SUSPENDIDO`, sospechoso, con el hash de la solicitud) y lo notifica. Si no se puede escribir el log de auditoria, no se suspende (aviso por stderr; el siguiente `scan` lo reintenta). El codigo de salida de `scan` no cambia por la cuarentena. El admin decide:

- `sudo bastionlx liberar ID`: `SIGCONT`; la solicitud pasa a `ejecutada` con resultado `{"accion": "liberar", "pid": ..., "senal": "SIGCONT"}`.
- `sudo bastionlx terminar ID`: `SIGKILL`; igual con `"terminar"`. No se deshace y no pide confirmacion (ningun otro comando la pide).

Solo valen para solicitudes de tipo proceso en estado `pendiente` (sobre una operacion dan error y piden `aprobar` o `rechazar`). `aprobar` y `rechazar` sobre una solicitud de proceso se rechazan con un mensaje que indica usar `liberar` o `terminar`. `ver ID` y `pendientes` las muestran con pid, nombre, exe, usuario y regla, saneados. Antes de CADA senal (suspender, liberar, terminar) se comprueba que el PID sigue siendo el mismo proceso (`create_time` de psutil con tolerancia de 1 s y mismo exe): si no coincide o el proceso ya no existe, no se envia ninguna senal, la solicitud pasa a `fallida` con el motivo y se alerta (`PROCESO-CUARENTENA-FALLIDA`); en `liberar` y `terminar` eso sale con codigo 7.

Limites:
- **Es reactiva, no preventiva**: actua despues del `scan`, el proceso corre hasta entonces. No sustituye a `noexec` en `/tmp` ni a un control tipo `fanotify` (mejora futura).
- **Tope por scan** (5 por defecto): los que lo superan no se suspenden y se avisa con una sola alerta agregada (`PROCESO-CUARENTENA-TOPE`, solo cuenta y pids).
- **Exclusiones, nunca se suspenden**: PID 1, hilos del kernel (sin exe, pid 2 o ppid 2), el propio bastionlx y sus descendientes, **todos sus ancestros** (sudo, shell, terminal: para no dejar al admin sin sesion) y los procesos cuyo nombre empieza por `sshd`.
- **Ruta borrada en directorios del sistema**: `PROC-EXE-BORRADO` solo se suspende si la ruta del ejecutable (sin el sufijo ` (deleted)`) no esta bajo `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/opt` ni `/snap` (tras un `apt upgrade` muchos demonios legitimos aparecen asi). `PROC-EXE-TMP` (`/tmp`, `/var/tmp`, `/dev/shm`) se suspende siempre que no este excluido.
- **Sin rechazo automatico**: las solicitudes de proceso NO se rechazan solas a los 7 dias (a diferencia de las de tipo operacion), porque el proceso quedaria congelado para siempre; siguen pendientes hasta que el admin ejecute `liberar` o `terminar`.
- Idempotente: no se crea otra solicitud para el mismo pid y `create_time`, ni se vuelve a suspender un proceso ya parado ni uno ya liberado.

## Configuracion de alertas
Tras comparar, `scan` selecciona los hallazgos a notificar (criticos siempre; sospechosos solo la primera vez), los envia a los canales activos, escribe cada uno en el log de auditoria (cadena de hashes, con ancla por syslog) y, solo si algun canal entrego, marca como vistos los sospechosos. Un canal que falla solo genera un aviso en stderr; el codigo de salida no cambia. La excepcion es el log de auditoria: si no se puede escribir, `scan` avisa por stderr y sale con 6.

### Variables de entorno (correo)
Los secretos **nunca** van en el repo ni en `config.toml`: solo en `/etc/bastionlx/env` (root, 600), que carga `bastionlx-env`. Nombres de las variables:

- `BASTIONLX_SMTP_HOST`, `BASTIONLX_SMTP_USUARIO`, `BASTIONLX_SMTP_CLAVE`, `BASTIONLX_MAIL_DE`, `BASTIONLX_MAIL_PARA` (lista separada por comas): obligatorias. Si falta alguna, el aviso lista sus nombres. `BASTIONLX_MAIL_DE` y cada direccion de `BASTIONLX_MAIL_PARA` se validan antes de conectar (parte local, un solo `@`, dominio con punto, sin espacios ni saltos de linea); si alguna no es valida, el error nombra la variable y la direccion.
- Si el servidor rechaza las credenciales (o corta la conexion durante el login), el aviso indica que para Gmail hace falta una contrasena de aplicacion de 16 caracteres sin espacios; nunca incluye la clave.
- `BASTIONLX_SMTP_PORT`: opcional, 587 por defecto.
- `BASTIONLX_SMTP_INSEGURO=1`: opcional; sin ella STARTTLS es obligatorio y se verifica el certificado. Con ella se permite enviar sin cifrar y se avisa por stderr.

Se envia un unico correo por scan con todos los hallazgos seleccionados, criticos primero.

### Fichero TOML opcional
Ruta fija `/etc/bastionlx/config.toml` (ya no hay `--config`; `[bastionlx] grupo_admin` fija el grupo de admins, por defecto `bastionlx`; `auditoria.ruta` se ignora: el log es siempre `/var/lib/bastionlx/auditoria.log`). No admite secretos: si contiene claves llamadas `clave`, `password`, `token` o `secret`, se rechaza.

    [auditoria]
    ruta = "/var/lib/bastionlx/auditoria.log"

    [syslog]
    direccion = "/dev/log"        # o "host:514" (UDP)

    [alertas]
    email = true                  # por defecto false
    syslog = true                 # por defecto true

    [cuarentena]
    activa = false                # por defecto false (ver "Cuarentena de procesos")
    tope_por_scan = 5

El log, la base de datos y `/var/lib/bastionlx` son de `root:root` (600 y 700): los crea y ajusta `despliegue/02-instalar.sh`. Ninguna cuenta de servicio los posee.

### Variables de entorno bajo `sudo`: `bastionlx-env`
No se usan `--preserve-env`, `SETENV` ni `env_keep`. Las variables del correo viven en `/etc/bastionlx/env` (`root:root`, 600; ejemplo en `despliegue/env.example`, lineas `NOMBRE=valor`) y el admin lanza:

    sudo /opt/bastionlx/bin/bastionlx-env scan

`bastionlx-env` (de root, 755) comprueba que el fichero es `root:root` 600 (si no, aborta con un error claro), lo carga y ejecuta `/opt/bastionlx/bin/bastionlx` con los mismos argumentos. Nunca imprime el contenido. No escribas la clave en la linea de comandos (quedaria en el historial y en `ps`). Para tareas programadas, usa una unidad systemd que ejecute `bastionlx-env` como root.

### Python aislado (`-I`)
El ejecutable `bastionlx` es `scripts/bastionlx`, con la primera linea `#!python -I`. Al instalar, pip la reescribe con la ruta del Python del venv y conserva `-I` (modo aislado: ignora `PYTHONPATH` y demas variables `PYTHON*`, el directorio actual y del script y los paquetes del usuario), como defensa en profundidad. No se usa `[project.scripts]` porque el lanzador que genera no admite opciones del interprete. La instalacion en `/opt/bastionlx` (de root, no escribible por otros; nunca editable desde `~/Desktop`) la hace `despliegue/02-instalar.sh` con un venv nuevo y `pip install` sin `-e` desde una copia temporal, y comprueba con `head -1 /opt/bastionlx/bin/bastionlx` que lleva `-I`. Equivalente a mano: `/opt/bastionlx/bin/python -I -m bastionlx ...`.

## Desarrollo
    python -m venv .venv && .venv\Scripts\activate   # en Linux: source .venv/bin/activate
    pip install -e .[dev]
    pytest
