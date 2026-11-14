# bastionlx · Plan de la Fase 3 (v3): bastionado activo (interceptación de operaciones sensibles)

Sustituye a `plan-fase3.md` (v1) y `plan-fase3-v2.md`. La v3 elimina todo lo que la v2 se había inventado (programas `bastionlx-sol` y `bastionlx-admin`, grupos de solicitantes y reglas de sudoers para ellos) y adopta el modelo que describe el alumno.
Fuente: MemoriaProyecto.md §0, §5 (flujo de bastionado activo), §6.1 (Fase 3, 10 días: "bloqueo preventivo funcional en VM de pruebas"), §6.2, §7.

## 0. Reglas para quien implemente (Claude Code en la VM)

- Un bloque por encargo. Al terminar un bloque, para e informa. No empieces el siguiente sin que te lo pidan.
- **Nunca** ejecutes `sudo` ni modifiques `/etc`, `/opt`, `/var/lib/bastionlx`, `/var/spool`, usuarios, grupos o servicios del sistema. Lo que afecte al sistema se entrega como **fichero de ejemplo** en `despliegue/` y lo instala el usuario a mano.
- Sin commits. Castellano en código, comentarios y mensajes. Estilo del código existente: rutas y fuentes inyectables, dicts serializables, errores sin traceback, secretos nunca en logs ni en la base de datos.
- Tests con `pytest` sin tocar el sistema real (`tmp_path`, `monkeypatch`, ejecutores simulados). `.venv/bin/pytest -q` debe pasar al final de cada bloque.
- Código que toca privilegios (bloques 4 y 6): mínimo, sin dependencias nuevas, revisable línea a línea (MemoriaProyecto.md §2, punto 3).

## 1. Modelo de roles (lo único que importa; léelo antes de diseñar)

Dos tipos de persona y **nada más**:

| Quién | Permisos en bastionlx | Qué hace |
|---|---|---|
| **Admins de bastionlx = rol de seguridad** (empleados de ciberseguridad) | Son los miembros de **un grupo del sistema que ya tiene acceso root**. El nombre del grupo se configura (`[bastionlx] grupo_admin = "..."` en el TOML). Son **varios**, cada uno con su cuenta individual. | Aprueban o rechazan solicitudes, y administran la herramienta (`init-baseline`, `scan`, `show`, `verificar-auditoria`, y decidir sobre procesos en cuarentena). Son la **raíz de confianza**: si no se puede confiar en ellos, el diseño carece de sentido. Se documenta como decisión de diseño. |
| **Cualquier otro empleado** del equipo crítico | **Ninguno.** Sin grupo propio, sin reglas de sudoers, sin root. | Solo puede **pedir** un cambio (por ejemplo, pasar a un grupo con `sudo`). |

- **No hay** grupos de solicitantes, ni programas separados para ellos, ni regla de sudoers para ellos. Las cosas de la v2 que se llamaban `bastionlx-sol`, `bastionlx-op`, `bastionlx-seg` y `bastionlx-admin` **no existen**: no las crees.
- "Seguridad" y "admin de bastionlx" son la misma figura. En el código, un único concepto: `admin`.
- **Ejecución automática:** el admin aprueba y el sistema ejecuta, sin que el solicitante haga nada y **sin demonio**.
- **Autoaprobación:** un admin puede aprobar una solicitud suya (no hay segunda persona). Se marca `autoaprobada` en el log y se notifica por syslog y email con severidad alta. No se bloquea.
- **Trazabilidad:** como cada admin tiene cuenta propia, cada aprobación registra quién la hizo (`SUDO_USER`).
- La Fase 4 añadirá el TOTP **del admin** al aprobar. Deja una interfaz `Aprobador` para que encaje sin rehacer nada.

## 2. Diseño

### 2.1 Un solo componente privilegiado: `bastionlx` (ya existe), con tres zonas de subcomandos
| Zona | Quién | Subcomandos |
|---|---|---|
| Usuario sin privilegios | cualquier empleado, **sin sudo** | `solicitar`, `estado` (ver sus propias solicitudes) |
| Administración | admin, con `sudo bastionlx ...` (root) | `init-baseline`, `scan`, `show`, `verificar-auditoria`, `pendientes`, `ver`, `aprobar`, `rechazar`, `resolver`, `liberar`, `terminar` |
- Los subcomandos de administración **se niegan** si el euid no es root o si el usuario real (`SUDO_UID`) no pertenece al grupo de `grupo_admin`. Sin `grupo_admin` en el TOML, se niegan todos.
- `SUDO_UID` solo se acepta si el uid real es root (un proceso normal podría fijarlo a mano).
- Los admins ya tienen `sudo` por su grupo: **no hace falta un fichero de sudoers para la herramienta.**
- Instalación en `/opt/bastionlx`, propiedad de root y no escribible. Nunca desde una instalación editable de `~/Desktop`: root ejecutaría código escribible por el usuario.
- Rutas fijas en el código (constantes), no elegibles por el invocador en las zonas privilegiadas: base de datos `/var/lib/bastionlx/bastionlx.db`, configuración `/etc/bastionlx/config.toml`, log de auditoría `/var/lib/bastionlx/auditoria.log`, buzón `/var/spool/bastionlx/pendientes/`. Las opciones `--db`, `--config` y `--log` desaparecen de las zonas privilegiadas (o solo se aceptan en modo de pruebas explícito, desactivado en producción).

### 2.2 Cómo pide un empleado sin ningún permiso: el buzón
- `/var/spool/bastionlx/pendientes/` con permiso **1733** (sticky, como `/tmp`): cualquiera puede **dejar** un fichero, pero no listar ni borrar los de otros. Propiedad de root.
- `bastionlx solicitar ...` (sin sudo) valida la petición contra el catálogo (para dar un error rápido al usuario) y deja un fichero JSON creado con `O_CREAT|O_EXCL|O_NOFOLLOW`, modo 0600, nombre aleatorio.
- **Quién pidió = el dueño del fichero** (uid del inodo): solo root puede cambiar el dueño de un fichero, así que no se puede falsificar. El JSON no incluye el solicitante.
- **Ingesta (la hace `sudo bastionlx pendientes`, como root):** para cada fichero, `lstat`/`fstat` y se rechaza si no es un fichero regular, si tiene más de un enlace duro, si es un enlace simbólico, si su dueño es root, si pesa más de 4 KiB, o si el JSON no es válido. Se revalida **desde cero** contra el catálogo (la validación del cliente no cuenta). Se calcula el hash de `argv`, se guarda la solicitud en la base de datos y se **borra el fichero**. A partir de ahí el solicitante ya no puede modificar nada.
- **Caducidad:** 1 hora desde `ctime` del fichero (el usuario no puede falsificar `ctime`; `mtime` sí).
- **Tope por usuario:** como el buzón no se puede listar, el tope se aplica en la ingesta: máximo 5 pendientes por uid; las demás se descartan con alerta. Límite conocido: un usuario local puede llenar el buzón; se documenta (mitigación: sistema de ficheros aparte o cuota).
- `estado`: el usuario consulta sus solicitudes; la base de datos es de root, así que `estado` lee un registro público de estados sin datos sensibles (`/var/spool/bastionlx/estado/<uid>.json`, modo 0644, solo id, estado y fecha) que escribe el admin al decidir. Fuera de ese fichero, el usuario no ve nada.

### 2.3 Una sola cuenta de servicio menos: todo corre como root
Decisión de diseño que simplifica y cierra fallos de la revisión de la v2 (identidad por `SUDO_UID`, qué usuario corre `scan`, ficheros `-journal` de root dentro de un directorio de otro usuario, falsificación de aprobaciones por quien controle una cuenta de servicio):
- `scan`, `init-baseline`, `aprobar`, etc. los ejecuta el admin con `sudo`, es decir, como root.
- Base de datos, log de auditoría, configuración y fichero de entorno del correo: `root:root`, modo 600 (ficheros) o 700 (directorios). Ninguna cuenta de servicio las posee.
- **Pendiente de confirmar por el alumno:** retirar la cuenta `bastionlx` y las ACL de sudoers que se crearon en la VM en la Fase 1 y 2 (ya no hacen falta, porque root lee `/etc/sudoers`). Hasta que lo confirme, no toques nada del despliegue actual; escribe el código para que funcione igual como root.
- Consecuencia buena: como solo root escribe el log, la cadena de hashes no se puede falsificar sin ser root; **no hace falta HMAC**. Y como solo root toca la base de datos, el `argv` no puede cambiar entre `ver` y `aprobar`; **no hace falta `--hash`** en `aprobar`.

### 2.4 Ciclo de vida de una solicitud
Estados: `pendiente` → `ejecutando` → `ejecutada` | `fallida` | `incierta`; además `rechazada` y `caducada`.
- Aprobar es **`sudo bastionlx aprobar ID`**: ese mismo comando ejecuta la operación como root. No hay estado `aprobada` de espera ni caducidad de 15 min.
- **Caducidad de pendientes: 1 hora** (configurable en el TOML). Una caducada no se puede aprobar.
- **Un solo uso:** el paso `pendiente` → `ejecutando` es atómico (`UPDATE ... WHERE id=? AND estado='pendiente' AND caduca > ahora`, comprobar `rowcount`).
- Se guarda el `argv` normalizado y su `sha256`; antes de ejecutar se recalcula y se revalida contra el catálogo.
- **`incierta`:** si el comando muere tras pasar a `ejecutando`, no se sabe si se aplicó. Al abrir la base, o con `pendientes`, las solicitudes `ejecutando` con más de N minutos pasan a `incierta`, se alerta, y un admin la resuelve a mano con `resolver ID --ejecutada|--no-ejecutada`.
- **Auditoría fail-closed:** si no se puede escribir en el log el paso a `ejecutando`, **no se ejecuta**. (En `scan` sigue siendo fail-open con código 6; aquí no.)
- Cada transición se audita y se notifica por los canales de la Fase 2. Rechazos, caducidades, `incierta`, `autoaprobada`, descartes del buzón e intentos inválidos son alertas. `LogAuditoria.registrar` espera un dict de hallazgo (`severidad`, `regla`, `detalle`, `huella`): las transiciones se adaptan a esa forma, con huella que incluya id y estado. Severidades en minúscula como el código: `critico`, `sospechoso`, `normal`.
- **Bloqueo del log:** `_ultimo_hash` lee el fichero entero sin bloqueo. Con `scan` y `aprobar` escribiendo a la vez la cadena se puede bifurcar. Añadir `flock` exclusivo en `LogAuditoria.registrar`.
- Esquema genérico desde el principio: `id`, `tipo` (`operacion` | `proceso`), `solicitante_uid` y nombre, `argv` (nullable), `hash_argv`, `severidad`, `efecto`, `estado`, `creada`, `caduca`, `decidida_por`, `decidida`, `resultado`. Reloj inyectable. Fechas ISO UTC.

### 2.5 Catálogo de operaciones (lista blanca)
Rutas absolutas fijas, nunca `PATH`. Se usa `--` antes de los argumentos posicionales, y se rechaza cualquier argumento que empiece por `-` que no esté en la lista. Se rechazan `:` y saltos de línea en `-c`.

| Operación | Binario | Opciones permitidas |
|---|---|---|
| Alta de usuario | `/usr/sbin/useradd` | `-m`, `-s <shell de /etc/shells>`, `-G <grupos>`, `-c <comentario>`, nombre |
| Cambio de grupos | `/usr/sbin/usermod` | `-aG <grupos>`, `-G <grupos>`, `-g <grupo>`, `-L`, `-U`, nombre |
| Alta/baja en grupo | `/usr/bin/gpasswd` | `-a <usuario> <grupo>`, `-d <usuario> <grupo>` |
| Baja de usuario | `/usr/sbin/userdel` | `-r` opcional, nombre |
| Bloqueo/desbloqueo de cuenta | `/usr/bin/passwd` | **solo `-l` y `-u`**, nombre |

- **`passwd`: solo `-l` y `-u`** (decisión del alumno): fijar la contraseña de otra persona obligaría a manejar una contraseña dentro de bastionlx, que está prohibido. Cada usuario cambia la suya con `passwd` sin pasar por bastionlx. La de un tercero la fija el admin a mano.
- Se rechazan siempre: `-o`, `-u` con UID 0 o cualquier GID 0, `-R`/`--root`, `--prefix`, y operaciones sobre `root`.
- **Se rechazan también las operaciones sobre las cuentas de los admins y sobre el propio grupo de admins** (`userdel`, `usermod -L`, `gpasswd -d`, cambios de grupos...). Un solicitante no puede dejar fuera a un admin.
- Nombres de usuario y grupo validados con `^[a-z_][a-z0-9_-]{0,31}$`; los grupos deben existir.
- Severidad calculada: **crítica** si toca un grupo de `GRUPOS_PRIVILEGIADOS` del motor, o el grupo de admins. `-g`, `-G` y `gpasswd` pasan por el cálculo.
- Edición de sudoers: **fuera de la Fase 3**.

### 2.6 Ejecución (dentro de `aprobar`)
1. Comprueba que el que lanza es admin (2.1), estado `pendiente`, no caducada.
2. Revalida `argv` contra el catálogo y recalcula el hash.
3. Audita el paso a `ejecutando` (fail-closed) y lo marca de forma atómica.
4. `subprocess.run(argv, shell=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}, close_fds=True, timeout=...)`. Sin lectura del entorno del usuario.
5. Guarda código de salida y estado final, audita, notifica y actualiza el registro público de `estado`.
6. Guarda el efecto esperado (ver 2.8).

### 2.7 Cuarentena de procesos (decisión del alumno: decide el admin)
- Desactivada por defecto (`[cuarentena] activa = false`).
- Cuando `scan` detecta `PROC-EXE-TMP` o `PROC-EXE-BORRADO` y la cuarentena está activa, crea una solicitud de `tipo = proceso` **por PID** (solicitante: el sistema) y suspende el proceso con `SIGSTOP`.
- **El admin decide**: `sudo bastionlx liberar ID` (`SIGCONT`) o `sudo bastionlx terminar ID` (`SIGKILL`).
- Antes de cada señal se comprueba que el PID sigue siendo el mismo proceso (`create_time` de psutil guardado en la solicitud); si no, se cancela y se alerta. **Hay que añadir `create_time` a los atributos del collector de procesos** (`_ATRIBUTOS` en `collectors/procesos.py`). `scan` hoy agrupa procesos por ejecutable: para la cuarentena hace falta el detalle por PID.
- Es una contención **reactiva** (tras el `scan`), no preventiva: no cubre del todo el requisito del README ("bloquear la ejecución de procesos sospechosos hasta confirmación"). Se documenta el límite; `fanotify` queda como mejora futura. Prevención complementaria en `despliegue/`: montar `/tmp`, `/var/tmp` y `/dev/shm` con `noexec`.

### 2.8 Detección de bypass (§5, paso 7) y baseline
- Al ejecutarse una solicitud se guarda su **efecto esperado** (por ejemplo, "usuario X entra en el grupo sudo"), de **un solo uso**, vinculado a la solicitud y con ventana de tiempo.
- `motor.comparar(actual, baseline)` es hoy una función pura: pasarle los efectos como parámetro y actualizar `tests/test_motor.py`.
- En `scan`: si un hallazgo coincide con un efecto vigente, pasa a `normal` con referencia (`autorizado: #ID`) y el efecto se consume. Si no, sigue crítico y se añade la regla crítica **`OP-SIN-APROBAR`**.
- **La baseline no se regenera sola** (decisión del alumno): se reconcilia por efectos.
- Límite: quien tenga root (los admins, o un atacante con root) puede saltarse el bloqueo; solo se detecta después.

## 3. Bloques de trabajo (~10 días)

| Bloque | Contenido | Ficheros principales | Días |
|---|---|---|---|
| 1 | Modelo de solicitudes (esquema genérico), estados, transiciones, caducidad de 1 h, paso atómico, `incierta`, reloj inyectable, `flock` en el log | `bastionado/solicitudes.py`, `baseline/store.py`, `alertas/auditlog.py` | 1,5 |
| 2 | Catálogo y validador de `argv`, severidad, protección de admins | `bastionado/catalogo.py`, `rules/motor.py` | 1,5 |
| 3 | Buzón: `solicitar` (sin privilegios), `estado`, ingesta segura (`pendientes`), tope por uid, ctime, rutas fijas | `bastionado/buzon.py`, `cli.py` | 2 |
| 4 | Zona de administración: comprobación de root y grupo admin, `ver`, `aprobar` (ejecución automática), `rechazar`, `resolver`, autoaprobación marcada, auditoría fail-closed, interfaz `Aprobador` | `bastionado/roles.py`, `bastionado/ejecutor.py`, `bastionado/aprobacion.py` | 2 |
| 5 | Efectos esperados, `OP-SIN-APROBAR`, reconciliación sin regenerar la baseline | `rules/motor.py`, `bastionado/efectos.py` | 1 |
| 6 | Cuarentena de procesos (`liberar`/`terminar`), `create_time` y detalle por PID | `bastionado/cuarentena.py`, `collectors/procesos.py` | 1 |
| 7 | Despliegue: ficheros de ejemplo, buzón y permisos, `noexec`, guion de prueba de punta a punta, README actualizado | `despliegue/`, `README.md` | 0,5 |

## 4. Tests mínimos por bloque
- **1:** transiciones válidas e inválidas, caducidad (reloj inyectado), doble aprobación imposible (dos hilos), hash de `argv`, paso a `incierta`, escritura concurrente al log sin bifurcar la cadena.
- **2:** cada operación permitida; rechazo de `-o`, UID/GID 0, `root`, nombres inválidos, grupos inexistentes, opciones desconocidas, argumentos que empiezan por `-`, `:`/saltos de línea en `-c`, `passwd` sin `-l`/`-u`, operaciones sobre cuentas de admins; severidad crítica para grupos privilegiados.
- **3:** el solicitante lo da el dueño del fichero (simulado con `os.stat`), no el JSON; se rechazan enlaces simbólicos, enlaces duros, ficheros de más de 4 KiB, dueño root, JSON inválido, `argv` fuera del catálogo; el tope de 5 por uid; `ctime` y no `mtime`; el fichero se borra tras la ingesta.
- **4:** sin root o sin ser miembro del grupo admin se niega; sin `grupo_admin` se niega; `SUDO_UID` ignorado si el uid real no es root; ejecución con `subprocess` simulado (`shell=False`, entorno limpio); hash distinto rechazado; auditoría fallida → no ejecuta; autoaprobada marcada y notificada.
- **5:** cambio autorizado pasa a normal y consume el efecto; el mismo cambio otra vez, o sin solicitud, da `OP-SIN-APROBAR`.
- **6:** PID reutilizado cancela; `liberar` y `terminar` con señales simuladas.

## 5. Prueba de punta a punta en la VM (la hace el usuario)
1. **Snapshot de la VM antes de empezar.** Mantener una terminal root abierta.
2. Crear dos usuarios de prueba: uno **sin ningún permiso** (solicitante) y otro en el grupo admin (con sudo). Fijar `grupo_admin` en el TOML. (Nunca usar `kali` como solicitante: tiene `sudo ALL`.)
3. Crear el buzón con permiso 1733 y reinstalar `/opt/bastionlx`.
4. **Hacer `init-baseline` después de los cambios de sudoers**, o el hallazgo `SUDO-NOPASSWD-ALL` salta.
5. Casos: el solicitante intenta `usermod` directamente (debe fallar por no tener sudo); pide el cambio con `bastionlx solicitar`; el admin ejecuta `pendientes`, `ver` y `aprobar`, y el cambio se aplica solo; `scan` lo marca autorizado. Después un admin hace el mismo cambio a mano y `scan` da `OP-SIN-APROBAR`. Probar rechazo, caducidad a la hora, autoaprobación, solicitud `incierta`, tope de 5 y cuarentena.

## 6. Decisiones cerradas por el alumno
- Sin demonio: `sudo bastionlx aprobar ID` aprueba y ejecuta.
- Un solo componente privilegiado, los admins; los demás empleados no tienen ningún permiso en bastionlx y piden por un buzón de ficheros.
- Admins = miembros de un grupo del sistema que ya tiene acceso root, varios, con cuentas individuales.
- Ejecución automática al aprobar; el admin es de confianza y puede autoaprobarse con alerta.
- Ruta fija de la base de datos: `/var/lib/bastionlx/bastionlx.db`.
- Baseline reconciliada por efectos, sin regenerarla sola.
- Cuarentena de procesos: decide el admin (`liberar` o `terminar`); desactivada por defecto.
- Caducidad de solicitudes pendientes: 1 hora.
- `passwd`: solo `-l` y `-u`.

## 7. Pendiente de confirmar por el alumno
- Retirar la cuenta de servicio `bastionlx` y las ACL de sudoers creadas en la Fase 1 y 2, y que todo corra como root (2.3).

## 8. Límites conocidos (para la memoria)
- Quien tenga root puede saltarse el bloqueo; solo se detecta después (`OP-SIN-APROBAR`).
- Los admins son de confianza: si una cuenta de admin cae sin 2FA, cae el control. La Fase 4 añade su TOTP.
- Un usuario local puede llenar el buzón (la ingesta limita lo que acepta, no el espacio).
- Sin `fanotify`, la contención de procesos es reactiva, no preventiva.
- La cadena de hashes del log no impide que alguien con root la reescriba entera; solo la comparación con el ancla de syslog lo delata.
- Un `250 OK` de SMTP no garantiza la entrega del correo de alerta.
