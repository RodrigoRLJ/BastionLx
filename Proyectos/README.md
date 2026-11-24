# bastionlx
Herramienta forense rutinaria y bastionado activo para sistemas Linux criticos. Diseno en MemoriaProyecto.md.

## Estado
- Fase 1 (MVP forense de solo lectura) y Fase 2 (alertas por syslog y correo, log de auditoria con cadena de hashes): completas.
- Fase 3 (bastionado activo, plan en `docs/plan-fase3-v4.md`): bloques 1 a 5 y 7 hechos (solicitudes, catalogo, buzon, zona de administracion, efectos esperados y `OP-SIN-APROBAR`, despliegue). Pendiente: bloque 6 (cuarentena de procesos con `liberar` y `terminar`).
- Fase 4 (autenticacion propia con contrasena y TOTP, plan en `docs/plan-fase4-v2.md`): bloques 4.1 a 4.6 implementados. Ver la seccion "Fase 4" mas abajo.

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

## Fase 4: autenticacion propia (contrasena y TOTP)
Plan en `docs/plan-fase4-v2.md`. Un admin, ademas de ser miembro del grupo `bastionlx`, se autentica con la herramienta: contrasena de bastionlx (distinta de la del sistema) mas codigo TOTP de 6 digitos de su movil, presentados juntos en `login`. Si son correctos se abre una **sesion**: caduca a los 15 minutos de inactividad (cada comando autenticado la renueva) y a las 4 horas como maximo, y va ligada al usuario y a su terminal. Para la futura aplicacion grafica (Fase 5) existe el **modo token**: `login --token` lee contrasena y codigo de stdin e imprime un token una sola vez; despues se usa `--token-stdin`. Esta seccion completa lo dicho arriba sobre `sudo` y la sesion root directa; el resto no cambia.

**Sin sesion no funciona ningun comando de administracion.** Lo unico que no exige sesion es `solicitar`, `estado`, `login` y la ayuda (`-h`, `--help`). Los `admin-*` solo se ejecutan desde root directo (no por `sudo`).

### Politica de contrasena
Solo ASCII imprimible sin espacios, de 12 a 128 caracteres, con al menos 2 mayusculas, 2 minusculas, 2 numeros y 2 caracteres especiales. Se aplica al dar de alta, resetear y cambiar. Sin cambio periodico obligatorio (NIST SP 800-63B): solo se cambia por perdida o sospecha de compromiso.

### Bloqueo del login
3 fallos seguidos dan un bloqueo de 5 minutos. Si tras esos 5 minutos vuelven 3 fallos seguidos, bloqueo de 1 hora, y cada bloqueo posterior tambien es de 1 hora. Un login correcto lo pone a cero. Durante el bloqueo no se evalua nada (`cuenta bloqueada hasta HH:MM UTC`). El mensaje de fallo es siempre `credenciales incorrectas`, sin decir cual factor fallo. Un codigo TOTP ya usado no vale otra vez.

### Comandos nuevos
| Comando | Quien | Que hace |
|---|---|---|
| `login [--token]` | admin | abre sesion con contrasena y codigo TOTP |
| `logout [--todas]` | admin | cierra la sesion actual o todas las del usuario |
| `sesion` | admin | muestra usuario, terminal o token y el tiempo que queda |
| `cambiar-clave` | admin | cambia la contrasena y cierra todas sus sesiones; exige terminal |
| `totp-reiniciar` | admin | genera un secreto TOTP nuevo y cierra todas sus sesiones; exige terminal |
| `admin-alta USUARIO` | root directo | da de alta las credenciales de un admin (muestra el secreto TOTP una sola vez) |
| `admin-reset USUARIO` | root directo | reinicia sus credenciales, cierra sus sesiones y pone a cero los bloqueos |
| `admin-desbloquear USUARIO` | root directo | levanta un bloqueo de login |
| `admin-estado [USUARIO]` | root directo | estado de las credenciales y del bloqueo; nunca muestra secretos |

Por ahora solo `login`, `logout` y `sesion` admiten el modo token: `cambiar-clave` y `totp-reiniciar` exigen terminal (limite provisional hasta la aplicacion grafica de la Fase 5). Eventos de auditoria: `LOGIN-OK`, `LOGIN-FALLIDO`, `LOGIN-BLOQUEO`, `LOGOUT`, `SESION-EXPIRADA`, `SESION-RECHAZADA`, `CLAVE-CAMBIADA`, `TOTP-REINICIADO`, `ADMIN-ALTA`, `ADMIN-RESET`, `ADMIN-DESBLOQUEO`; nunca llevan contrasenas, codigos, secretos ni tokens.

### Orden de despliegue seguro
Con la herramienta nueva y sin credenciales dadas de alta, ningun comando de administracion funciona. Detalle y guiones en `despliegue/README.md`:
1. Snapshot de la VM y consola de root directo abierta.
2. `sudo ./despliegue/02-instalar.sh` (crea `/etc/bastionlx/auth`, root 0700, sin tocar lo existente).
3. `admin-alta USUARIO` por cada admin, desde root directo y con el admin presente.
4. Probar `login` y las operaciones.
5. Solo entonces `sudo ./despliegue/03-instalar-sudoers.sh` (sudoers restringido a `bastionlx-env`, validado con `visudo -cf`; no se instala automaticamente en la reinstalacion) y, si se decide, quitar el `sudo` general a los admins.

### Recuperacion
Perdida de contrasena o del movil: `admin-reset USUARIO` desde root directo. Cuenta bloqueada: `admin-desbloquear USUARIO` desde root directo. Si todos los admins pierden las credenciales, `admin-reset` para cada uno.

### Limites conocidos
- **No hay `scan` automatico ni proceso privilegiado permanente**: los admins lanzan `scan` a mano y periodicamente.
- Las credenciales viven en el mismo equipo que protegen y las lee root. Con el sudoers restringido los admins no son root y no pueden leerlas; con `sudo` general, un admin comprometido las lee y la autenticacion no le protege. Quien tenga root completo siempre puede saltarse cualquier control del propio equipo.
- La sesion es una ventana: mientras dura, una terminal desatendida del admin puede ejecutar operaciones sin pedir nada.
- Quien tenga `sudo` general puede aparentar root directo con `sudo su -`; por eso los admins no deben tener `sudo` general.
- Quien controle la sesion de un admin puede bloquear su `login` con fallos repetidos (denegacion de servicio contra esa cuenta); queda auditado y alertado.
- Perder el movil exige `admin-reset`. Una deriva de reloj de mas de 30 s entre el movil y el equipo hace fallar el codigo.
- El secreto TOTP y la contrasena inicial solo se teclean o muestran con el admin presente y sin grabacion de pantalla.

## Aplicacion grafica (Fase 5)
`bastionlx-gui` es una ventana Tkinter para que los admins hagan lo mismo que con el CLI sin teclear comandos. No hay roles: todos los admins del grupo `bastionlx` pueden hacer lo mismo. Diseno en `docs/gui.md`; pasos de prueba manual en `despliegue/PRUEBA-E2E.md` (seccion 13).

- **Requisitos**: el paquete `python3-tk` del sistema y una pantalla (variable `DISPLAY`). Sin ellos el lanzador sale con un mensaje claro.
- **Como se lanza**: como tu usuario admin (miembro del grupo `bastionlx`), con `/opt/bastionlx/bin/bastionlx-gui` (lo instala `02-instalar.sh` junto a `bastionlx`). **Nunca como root**: el lanzador se niega. Necesita que `sudo -n` pueda lanzar `bastionlx-env` sin contrasena, que es justo lo que da el sudoers restringido de `03-instalar-sudoers.sh`; si no, la GUI avisa de que falta.
- **Lanzador de escritorio**: `02-instalar.sh` instala tambien una entrada en el menu de aplicaciones llamada "bastionlx" (con icono), asi que se abre con doble clic sin terminal. Para tenerla en el escritorio: `cp /usr/share/applications/bastionlx-gui.desktop ~/Desktop/` y marcarlo como de confianza si el gestor de archivos lo pide. Si el arranque falla, el motivo sale tambien en una ventana de aviso. Para quitarlo, ver `despliegue/README.md`.
- **Es un cliente fino del CLI**: no toca el nucleo ni lee ficheros del sistema. Cada accion ejecuta `sudo -n -- /opt/bastionlx/bin/bastionlx-env SUBCOMANDO ...` con lista de argumentos (sin shell) y entorno minimo, y usa el modo token: el token de sesion, la contrasena y los codigos viajan solo por stdin (`--token-stdin`), nunca en argumentos, entorno, ficheros ni logs. Una llamada al nucleo a la vez. Ante cualquier error inesperado descarta el token y vuelve a la pantalla de login. Cerrar la ventana cierra la sesion.
- **Pantallas**: login (contrasena y codigo TOTP); si la sesion es restringida, solo el cambio de contrasena; y la ventana principal con barra de sesion (usuario, cuenta atras, "Cerrar sesion" y "Cerrar todas mis sesiones") y cuatro pestanas:

| Pestana | Que hace |
|---|---|
| Solicitudes | lista las pendientes, muestra el detalle y permite aprobar o rechazar (con motivo opcional), y liberar o terminar procesos en cuarentena; siempre con confirmacion |
| Historico | consulta el log de auditoria con filtros (desde, regla, limite) y verifica la cadena de hashes |
| Sistema | ejecuta `scan`, muestra la baseline y los hallazgos, inicializa la baseline (doble confirmacion, hay que escribir `BASELINE`), revisa y resuelve solicitudes inciertas |
| Cuenta | estado real de la sesion, cambio de contrasena, reinicio del TOTP y cierre de sesion(es) |

- **Pestana Cuenta**: "Actualizar estado" consulta al nucleo los plazos reales. "Cambiar contrasena" pide la actual, la nueva y su repeticion, explica la politica y, si sale bien, cierra todas las sesiones y vuelve al login. "Reiniciar TOTP" pide contrasena y codigo actuales y muestra el secreto nuevo **una sola vez**, en grupos de 4, como texto no seleccionable: sin QR, sin boton de copiar y nunca en el portapapeles. Hay que **teclearlo a mano** en la aplicacion de codigos y confirmar con el codigo que genera (3 intentos, 5 minutos en total). Si se cancela, se cierra el dialogo o vence el plazo, no cambia nada.
- **Limites**: no hay refresco automatico (cada llamada autenticada renueva la inactividad, asi que la GUI no consulta sola); la cuenta atras de la barra es local y orientativa, la verdad la tiene el nucleo; la GUI no sustituye a `admin-alta`, `admin-reset` ni `admin-desbloquear`, que siguen siendo solo de root directo; y el secreto TOTP nuevo se anota a mano, sin copiar y pegar.

## Desarrollo
    python -m venv .venv && .venv\Scripts\activate   # en Linux: source .venv/bin/activate
    pip install -e .[dev]
    pytest
