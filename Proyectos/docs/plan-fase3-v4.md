# bastionlx · Plan de la Fase 3 (v4): bastionado activo (interceptación de operaciones sensibles)

**Esta v4 sustituye a `plan-fase3.md`, `plan-fase3-v2.md` y `plan-fase3-v3.md`: ignóralos.** Incorpora las decisiones del alumno y los endurecimientos de la revisión de la v3.
Fuente: MemoriaProyecto.md §0, §5 (flujo de bastionado activo), §6.1 (Fase 3, 10 días: "bloqueo preventivo funcional en VM de pruebas"), §6.2, §7.

## 0. Reglas para quien implemente (Claude Code en la VM)

- Un bloque por encargo. Al terminar un bloque, para e informa. No empieces el siguiente sin que te lo pidan.
- **Nunca** ejecutes `sudo` ni modifiques `/etc`, `/opt`, `/var/lib/bastionlx`, `/var/spool`, usuarios, grupos o servicios del sistema. Lo que afecte al sistema se entrega como **fichero de ejemplo** en `despliegue/` y lo instala el usuario a mano.
- **No cambies nada del despliegue actual** (cuenta `bastionlx`, ACL de sudoers, `/opt/bastionlx`): sigue funcionando así hasta el bloque 7. Escribe el código para que funcione igual como root.
- Sin commits. Castellano en código, comentarios y mensajes. Estilo del código existente: rutas y fuentes inyectables, dicts serializables, errores sin traceback, secretos nunca en logs ni en la base de datos.
- Tests con `pytest` sin tocar el sistema real (`tmp_path`, `monkeypatch`, ejecutores simulados). `.venv/bin/pytest -q` debe pasar al final de cada bloque.
- Código que toca privilegios (bloques 4 y 6): mínimo, sin dependencias nuevas, revisable línea a línea (MemoriaProyecto.md §2, punto 3).

## 1. Modelo de roles (léelo antes de diseñar)

Dos tipos de persona y **nada más**:

| Quién | Permisos en bastionlx | Qué hace |
|---|---|---|
| **Admins de bastionlx = rol de seguridad** (empleados de ciberseguridad) | Miembros del **grupo del sistema `bastionlx`** (nombre configurable: `[bastionlx] grupo_admin = "bastionlx"` en el TOML). Ese grupo ya da acceso root por `sudo`. Son **varios**, cada uno con su cuenta individual. | Aprueban o rechazan solicitudes y administran la herramienta (`init-baseline`, `scan`, `show`, `verificar-auditoria`, decidir sobre procesos en cuarentena). Son la **raíz de confianza**: si no se puede confiar en ellos, el diseño carece de sentido. Decisión de diseño documentada. |
| **Cualquier otro empleado** del equipo crítico | **Ninguno.** Sin grupo, sin sudoers, sin root. | Solo puede **pedir** un cambio (por ejemplo, pasar a un grupo con `sudo`). |

- `bastionlx` deja de ser una cuenta de usuario de servicio y pasa a ser **el grupo de los admins** (ver 2.3).
- **No hay** grupos de solicitantes, ni programas separados para ellos, ni sudoers para ellos. No existen `bastionlx-sol`, `bastionlx-op`, `bastionlx-seg` ni `bastionlx-admin`: no los crees.
- "Seguridad" y "admin de bastionlx" son la misma figura. En el código, un único concepto: `admin`.
- **Ejecución automática:** el admin aprueba y el sistema ejecuta, sin que el solicitante haga nada y **sin demonio**.
- **Autoaprobación:** un admin puede aprobar una solicitud suya. Se marca `autoaprobada` en el log y se notifica por syslog y email con severidad alta. No se bloquea.
- **Trazabilidad:** cada admin tiene cuenta propia; cada aprobación registra `SUDO_USER`.
- **Sesión root directa (`su -`, login como root): no actúa como admin.** Hace falta que el comando venga de `sudo` (con `SUDO_UID`); `sudo -i` sí vale. En un equipo crítico nadie debería tener sesión root directa sin ser administrador del equipo; por si acaso, bastionlx no se lo permite.
- `SUDO_UID` es falsificable por quien ya tenga `sudo ALL`; **es un límite aceptado y documentado** (quien tiene root puede hacer cualquier cosa de todos modos). No uses `/proc/self/loginuid`.
- La Fase 4 añadirá el TOTP **del admin** al aprobar. Deja una interfaz `Aprobador` para que encaje sin rehacer nada.

## 2. Diseño

### 2.1 Un solo componente privilegiado: `bastionlx` (ya existe), con dos zonas
| Zona | Quién | Subcomandos |
|---|---|---|
| Usuario sin privilegios | cualquier empleado, **sin sudo** | `solicitar`, `estado` (ver sus propias solicitudes) |
| Administración | admin, con `sudo bastionlx ...` (root) | `init-baseline`, `scan`, `show`, `verificar-auditoria`, `pendientes`, `ver`, `aprobar`, `rechazar`, `resolver`, `liberar`, `terminar` |

- Los subcomandos de administración **se niegan** si el euid no es root, si no hay `SUDO_UID` (sesión root directa) o si el usuario real no pertenece al grupo `grupo_admin`. Sin `grupo_admin` en el TOML, se niegan todos.
- **Pertenencia al grupo con `os.getgrouplist(nombre, gid_primario)`**, nunca con `gr_mem` (no incluye a quien lo tiene como grupo primario). Admitirlo por nombre de grupo resuelto a gid.
- **Python con `-I` (modo aislado)** bajo sudo: el entrypoint instalado en `/opt/bastionlx/bin` debe lanzar Python con `-I` (ignora `PYTHONPATH`, el directorio actual y los paquetes del usuario). Es defensa en profundidad por si sudoers lleva `env_keep` o `SETENV`. El venv y sus dependencias (psutil) son de root y no escribibles por otros.
- Los admins ya tienen `sudo` por su grupo: **no hace falta un sudoers para la herramienta.**
- Instalación en `/opt/bastionlx`, propiedad de root y no escribible. Nunca desde una instalación editable de `~/Desktop`.
- **Rutas fijas** en la zona de administración, como constantes del módulo (no opciones del CLI ni variables de entorno): base de datos `/var/lib/bastionlx/bastionlx.db`, configuración `/etc/bastionlx/config.toml`, log `/var/lib/bastionlx/auditoria.log`, buzón `/var/spool/bastionlx/pendientes/`. Las opciones `--db`, `--config` y `--log` **desaparecen** del CLI de esa zona; los tests sustituyen las constantes con `monkeypatch`. (Esto obliga a adaptar `tests/test_cli.py` y `tests/test_scan_alertas.py`, que hoy usan esas opciones.)

### 2.2 Cómo pide un empleado sin ningún permiso: el buzón
- `/var/spool/bastionlx/pendientes/` con permiso **1733** (sticky, como `/tmp`), propiedad de root: cualquiera puede **dejar** un fichero, pero no listar ni borrar los de otros. El programa **valida al arrancar** que el directorio es root, 1733 y que ningún padre es escribible por otros.
- `bastionlx solicitar ...` (sin sudo) valida contra el catálogo (para dar un error rápido) y deja un fichero JSON con `O_CREAT|O_EXCL|O_NOFOLLOW`, modo 0600, nombre aleatorio.
- **El solicitante es el dueño del fichero** (uid del inodo; solo root puede cambiarlo). El JSON no incluye solicitante.
- **Ingesta (`sudo bastionlx pendientes`, como root), segura:**
  - Abrir con `O_NOFOLLOW|O_NONBLOCK` usando `dir_fd`, `fstat` sobre el descriptor (no `lstat` previo), y leer como máximo 4097 bytes **una sola vez** (un FIFO bloquearía a root). Rechazar si no es fichero regular, si `nlink != 1`, si su dueño es root, si pesa más de 4 KiB o si el JSON es inválido.
  - **El dueño debe existir en passwd y ser humano** (UID ≥ `UID_MIN` de `/etc/login.defs`, shell interactiva). Se rechazan cuentas de servicio, uids huérfanos y `nologin`.
  - Revalidar **desde cero** contra el catálogo.
  - Ingesta **idempotente**: primero renombrar el fichero a un directorio de trabajo de la pasada (o usar clave única `dev, ino, ctime`), insertar en la base de datos y borrar; dos `pendientes` a la vez, o un fallo entre INSERT y borrado, no duplican.
  - **Sanear todo lo que escribió el solicitante** antes de mostrarlo o enviarlo: eliminar caracteres de control y secuencias ESC/ANSI, limitar longitud, escapar en cabeceras del correo.
  - **Antigüedad máxima: 7 días** desde `min(ctime, ahora)` en el momento de ingerir (el dueño puede refrescar `ctime` con `chmod`, así que un fichero sin ingerir no vive para siempre: pasado ese plazo se descarta sin alerta como "demasiado antigua (más de 7 días)"). Es el mismo plazo que el de las pendientes (2.4), una sola constante.
  - **Tope:** máximo 5 pendientes por uid; las demás se descartan. Las alertas de descarte se **agregan** (una por pasada y uid, no una por fichero) y se limita el número de ficheros procesados por pasada.
- `estado`: el usuario consulta sus solicitudes en `/var/spool/bastionlx/estado/<uid>.json`, con `chown <uid>`, modo **0400** y directorio root 755. Solo id, estado y fecha, sin datos sensibles. Lo escribe el admin al decidir.
- Límite documentado: un usuario local puede llenar el buzón. Mitigación: sistema de ficheros aparte o cuota (en `despliegue/`).

### 2.3 Todo corre como root; `bastionlx` pasa a ser el grupo de los admins
- `scan`, `init-baseline`, `aprobar`, etc. los ejecuta el admin con `sudo`, es decir, como root.
- Base de datos, log, configuración y fichero de entorno del correo: **`root:root`, modo 600** (ficheros) o 700 (directorios). Ninguna cuenta de servicio los posee. El código debe aplicar estos permisos al crear (`os.open(..., 0o600)` o `chmod`), no depender del umask.
- Consecuencia buena: como solo root escribe el log, la cadena de hashes no se puede falsificar sin ser root (**no hace falta HMAC**); y como solo root toca la base de datos, el `argv` no puede cambiar entre `ver` y `aprobar` (**no hace falta `--hash`**).
- **Despliegue (solo en el bloque 7; hasta entonces no se toca nada).** Hoy en la VM hay una cuenta de usuario `bastionlx` y unas ACL de lectura sobre `/etc/sudoers` y `/etc/sudoers.d/` (permisos añadidos a ese usuario, que hoy no puede leerlos). Cuando todo corra como root dejan de hacer falta. El guion de `despliegue/` debe seguir este orden:
  1. Pasar a root los ficheros de `/var/lib/bastionlx/` (`chown root:root`; base de datos, log, fichero de entorno).
  2. Quitar las ACL: `setfacl -R -b /etc/sudoers /etc/sudoers.d`.
  3. **Borrar la cuenta de usuario `bastionlx`** y **después** volver a crear el grupo con ese nombre (`groupadd bastionlx`): si el grupo se crea antes del borrado, `userdel` puede llevárselo.
  4. Añadir a cada admin: `usermod -aG bastionlx <usuario>`.

### 2.4 Ciclo de vida de una solicitud
Estados: `pendiente` → `ejecutando` → `ejecutada` | `fallida` | `incierta`; además `rechazada`. No hay estado `caducada`.
- **Antigüedad máxima de una pendiente: 7 días** (configurable, reloj inyectable). La columna `caduca` guarda ese plazo. Pasado, la solicitud **no se puede aprobar** (condición atómica `caduca > ahora` al pasar de `pendiente` a `ejecutando`), y ademas **se rechaza sola en el primer acceso** (decision del alumno): `Solicitudes.rechazar_vencidas` (alias interno `_rechazar_vencidas`) la pasa a `rechazada` con `decidida_por = "sistema"`, `decidida = ahora` y `resultado = "rechazada automaticamente: mas de 7 dias pendiente"` (el numero sale del plazo configurado), con una sola sentencia atomica (`UPDATE ... WHERE estado='pendiente' AND caduca <= ahora`). Nadie la lanza: no hay comando ni CLI, ningun otro modulo la llama y `pendientes` no la ejecuta como mantenimiento; se dispara sola al principio de `obtener` y `listar` (y por tanto de todo lo que lee el estado de una pendiente). **Limite:** se rechaza en el primer acceso tras cumplirse los 7 dias, no en el segundo exacto; hasta entonces sigue en `pendiente` en la base, pero ya no se puede aprobar. Auditoria: `Solicitudes` acepta un callback opcional `al_rechazar_auto(solicitud)`, llamado una vez por cada solicitud rechazada; el buzon (`pasada`) pasa uno que registra `SOLICITUD-RECHAZADA-AUTO` (severidad `normal`, mejor esfuerzo) en el log de auditoria y reescribe el fichero de estado del usuario. Si el callback falla, el acceso sigue (aviso por stderr).
- Aprobar es **`sudo bastionlx aprobar ID`**: ese mismo comando ejecuta la operación como root. No hay estado `aprobada` de espera.
- **Un solo uso:** `pendiente` → `ejecutando` es atómico (`UPDATE ... WHERE id=? AND estado='pendiente' AND caduca > ahora`, comprobar `rowcount`). SQLite: una conexión por hilo, `timeout` y `BEGIN IMMEDIATE`.
- Se guarda el `argv` normalizado y su `sha256`; antes de ejecutar se recalcula y se revalida contra el catálogo.
- **`incierta`:** si el comando muere, o un `timeout` lo mata a mitad (puede dejar locks de `/etc/passwd` o estado parcial), la solicitud queda `incierta`. La transición `ejecutando` → `incierta` la hace `pendientes` (nunca `store.abrir`, `show` ni `init-baseline`: `abrir` hoy no escribe y debe seguir así), con el reloj inyectado y tras N minutos. El admin la resuelve con `resolver ID --ejecutada|--no-ejecutada`.
- **Auditoría fail-closed:** si no se puede escribir en el log el paso a `ejecutando`, **no se ejecuta**. (En `scan` sigue siendo fail-open con código 6; aquí no.)
- La salida estándar y de error del comando se **acotan y sanean** antes de guardarlas en `resultado`.
- Cada transición se audita y se notifica por los canales de la Fase 2. Rechazos, `incierta`, `autoaprobada`, descartes del buzón e intentos inválidos son alertas. `LogAuditoria.registrar` espera un dict de hallazgo (`severidad`, `regla`, `detalle`, `huella`): las transiciones se adaptan a esa forma, con huella que incluya id y estado. Severidades en minúscula (`critico`, `sospechoso`, `normal`).
- **`flock` en el log:** `LogAuditoria.registrar` hoy lee el último hash y luego abre en `"a"`. El `flock` exclusivo debe envolver **lectura y escritura** (abrir con `a+`, `seek` para leer el último hash, bloquear antes). Un fichero de bloqueo aparte no vale.
- Esquema genérico desde el principio: `id`, `tipo` (`operacion` | `proceso`), `solicitante_uid` y nombre, `argv` (nullable), `hash_argv`, `severidad`, `efecto`, `estado`, `creada`, `caduca`, `decidida_por`, `decidida`, `resultado`. Reloj inyectable. Fechas ISO UTC.
- Disco lleno: buzón, base y log comparten `/var`; la auditoría fail-closed bloquea `aprobar` si se llena. Mitigación en `despliegue/`: sistemas de ficheros separados.

### 2.5 Catálogo de operaciones (lista blanca)
Rutas absolutas fijas, nunca `PATH`. Se usa `--` antes de los argumentos posicionales, y se rechaza cualquier argumento que empiece por `-` que no esté en la lista. Se rechazan `:` y saltos de línea en `-c`, y caracteres de control en cualquier argumento.

| Operación | Binario | Opciones permitidas |
|---|---|---|
| Alta de usuario | `/usr/sbin/useradd` | `-m`, `-s <shell de /etc/shells>`, `-G <grupos>`, `-c <comentario>`, nombre |
| Cambio de grupos | `/usr/sbin/usermod` | `-aG <grupos>`, `-G <grupos>`, `-g <grupo>`, `-L`, `-U`, nombre |
| Alta/baja en grupo | `/usr/bin/gpasswd` | `-a <usuario> <grupo>`, `-d <usuario> <grupo>` |
| Baja de usuario | `/usr/sbin/userdel` | `-r` opcional, nombre |
| Bloqueo/desbloqueo de cuenta | `/usr/bin/passwd` | **solo `-l` y `-u`**, nombre |

- **`passwd`: solo `-l` y `-u`** (decisión del alumno): fijar la contraseña de un tercero obligaría a manejar una contraseña dentro de bastionlx, que está prohibido. Cada usuario cambia la suya sin bastionlx.
- Se rechazan siempre: `-o`, `-u` con UID 0 o cualquier GID 0, `-R`/`--root`, `--prefix`, y operaciones sobre `root`.
- **Objetivos de las operaciones limitados a cuentas humanas:** UID ≥ `UID_MIN` (1000 en `/etc/login.defs`, excluyendo `nobody`) **y** home bajo `/home`. Así no se pide `usermod -L sshd` ni `userdel -r` sobre una cuenta de sistema o con un home fuera de `/home` (que borraría un árbol arbitrario como root).
- **Se rechazan también las operaciones sobre las cuentas de los admins y sobre el propio grupo `bastionlx`.** Un solicitante no puede dejar fuera a un admin.
- Nombres validados con `^[a-z_][a-z0-9_-]{0,31}$`; los grupos deben existir.
- **Severidad:** crítica si toca un grupo de `GRUPOS_PRIVILEGIADOS` del motor. **Ampliar esa lista** con `staff`, `kvm`, `libvirt`, `systemd-journal` y **el grupo de admins (`bastionlx`)**, que es siempre crítico. `-g`, `-G` y `gpasswd` pasan por el cálculo.
- Edición de sudoers: **fuera de la Fase 3**.

### 2.6 Ejecución (dentro de `aprobar`)
1. Comprueba que el que lanza es admin (2.1), estado `pendiente`, con menos de 7 días (`caduca > ahora`).
2. Revalida `argv` contra el catálogo y recalcula el hash.
3. Audita el paso a `ejecutando` (fail-closed) y lo marca de forma atómica.
4. `subprocess.run(argv, shell=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}, close_fds=True, timeout=...)`. Sin lectura del entorno del usuario.
5. Guarda código de salida y estado final, audita, notifica y actualiza el registro público de `estado`.
6. Guarda el efecto esperado (2.8).

### 2.7 Cuarentena de procesos (decisión del alumno: decide el admin)
- Desactivada por defecto (`[cuarentena] activa = false`).
- Cuando `scan` detecta `PROC-EXE-TMP` o `PROC-EXE-BORRADO` y la cuarentena está activa, crea una solicitud de `tipo = proceso` **por PID** y suspende el proceso con `SIGSTOP`.
- **Exclusiones obligatorias:** PID 1, hilos del kernel, el árbol de procesos del propio bastionlx y `sshd` (tras un `apt upgrade` muchos demonios tienen el exe `(deleted)`; sin esto `scan` los pararía solo), y un **tope de procesos suspendidos por `scan`**.
- **El admin decide**: `sudo bastionlx liberar ID` (`SIGCONT`) o `sudo bastionlx terminar ID` (`SIGKILL`).
- Antes de cada señal se comprueba que el PID sigue siendo el mismo proceso (`create_time` de psutil guardado en la solicitud); si no, se cancela y se alerta. **Añadir `create_time` a `_ATRIBUTOS` en `collectors/procesos.py`**; `scan` hoy agrupa por ejecutable, para la cuarentena hace falta el detalle por PID, y `create_time` debe entrar en el snapshot de la baseline.
- Es una contención **reactiva**, no preventiva: no cubre del todo el requisito del README ("bloquear la ejecución de procesos sospechosos hasta confirmación"). Límite documentado; `fanotify` queda como mejora futura. Prevención complementaria en `despliegue/`: montar `/tmp`, `/var/tmp` y `/dev/shm` con `noexec`.

### 2.8 Detección de bypass (§5, paso 7) y **reconciliación parcial de la baseline** (decisión del alumno)
- Al ejecutarse una solicitud se guarda su **efecto esperado**: la lista de **todos** los hallazgos (por huella estable) que esa operación va a provocar. Ejemplo: `useradd -G sudo X` genera `USR-NUEVO`, `GRP-NUEVO` (grupo privado), `GRP-MIEMBROS-PRIV` y `USR-GRUPO-PRIV`. El efecto es de **un solo uso**, vinculado a la solicitud y con ventana de tiempo.
- `motor.comparar(actual, baseline)` es hoy una función pura: pasarle los efectos como parámetro y actualizar `tests/test_motor.py`.
- En `scan`: si un hallazgo coincide con un efecto vigente, pasa a `normal` con referencia (`autorizado: #ID`) y **solo esas claves** (usuario y grupos afectados) se incorporan a la baseline (**reconciliación parcial**); el efecto queda consumido. Si no coincide, sigue crítico y se añade la regla crítica **`OP-SIN-APROBAR`** (cambio hecho por fuera de bastionlx).
- La baseline completa **no se regenera sola**. `init-baseline` es solo del admin.
- Límite: la reconciliación parcial no detecta que alguien se salga de un grupo y vuelva a entrar sin pasar por bastionlx (la baseline ya lo contiene). Se documenta.

## 3. Bloques de trabajo (~10 días)

| Bloque | Contenido | Ficheros principales | Días |
|---|---|---|---|
| 1 | Modelo de solicitudes (esquema genérico), estados, transiciones, antigüedad máxima de 7 días (las vencidas no se pueden aprobar; sin rechazo automático), paso atómico (`BEGIN IMMEDIATE`), `incierta` fuera de `abrir`, reloj inyectable, `flock` sobre lectura y escritura del log, permisos 0600 al crear base y log | `bastionado/solicitudes.py`, `baseline/store.py`, `alertas/auditlog.py` | 1,5 |
| 2 | Catálogo y validador de `argv`, objetivos humanos, severidad, grupos privilegiados ampliados, protección de admins | `bastionado/catalogo.py`, `rules/motor.py` | 1,5 |
| 3 | Buzón: `solicitar`, `estado`, ingesta segura, tope por uid, saneado, rutas fijas (retirar `--db`/`--config`/`--log` de la zona de administración y adaptar tests) | `bastionado/buzon.py`, `cli.py` | 2 |
| 4 | Zona de administración: root + `SUDO_UID` + grupo (`getgrouplist`), Python `-I`, `ver`, `aprobar` con ejecución automática, `rechazar`, `resolver`, autoaprobación marcada, auditoría fail-closed, interfaz `Aprobador` | `bastionado/roles.py`, `bastionado/ejecutor.py`, `bastionado/aprobacion.py` | 2 |
| 5 | Efectos esperados, `OP-SIN-APROBAR`, reconciliación parcial | `rules/motor.py`, `bastionado/efectos.py` | 1 |
| 6 | Cuarentena de procesos (`liberar`/`terminar`), `create_time` y detalle por PID, exclusiones | `bastionado/cuarentena.py`, `collectors/procesos.py` | 1 |
| 7 | Despliegue: guion del paso a grupo `bastionlx` y root (2.3, en orden), buzón y permisos, `noexec`, README actualizado, guion de prueba de punta a punta | `despliegue/`, `README.md` | 0,5 |

## 4. Tests mínimos por bloque
- **1:** transiciones válidas e inválidas (sin estado `caducada`), plazo de 7 días con reloj inyectado (una pendiente de hace 8 dias no se puede aprobar aunque nadie la haya leido; al hacer `obtener` o `listar` pasa a `rechazada` por `sistema` sin llamar a nada mas; una de hace 6 dias no se rechaza y se puede aprobar; `ejecutando` y estados finales no se tocan; el callback `al_rechazar_auto` se llama una vez por solicitud y no se repite en la segunda lectura; si falla, el acceso sigue; plazo configurable de 5 minutos; ningun modulo de `src/` fuera de `solicitudes.py` llama a `rechazar_vencidas`), doble aprobación imposible (dos hilos con conexión propia), hash de `argv`, `incierta` solo desde `pendientes`, `abrir` sigue sin escribir, escritura concurrente al log sin bifurcar la cadena, permisos 0600 en ficheros nuevos.
- **2:** cada operación permitida; rechazo de `-o`, UID/GID 0, `root`, nombres inválidos, grupos inexistentes, opciones desconocidas, argumentos que empiezan por `-`, `:`/saltos de línea/caracteres de control, `passwd` sin `-l`/`-u`, objetivos con UID < `UID_MIN` o home fuera de `/home`, operaciones sobre cuentas de admins y sobre el grupo `bastionlx`; severidad crítica para los grupos privilegiados (incluidos los nuevos).
- **3:** el solicitante lo da el dueño del fichero (`fstat` simulado), no el JSON; se rechazan FIFO, enlaces simbólicos, enlaces duros, más de 4 KiB, dueño root, dueño sin cuenta humana, JSON inválido, `argv` fuera del catálogo; tope de 5 por uid; alertas de descarte agregadas; `ctime` y no `mtime`; descarte de ficheros de más de 7 días; ingesta idempotente; se borra el fichero tras la ingesta; saneado de caracteres de control; directorio del buzón con permisos incorrectos se rechaza.
- **4:** sin root, sin `SUDO_UID` (sesión root directa) o sin pertenecer al grupo se niega (incluido el caso de usar el grupo primario); sin `grupo_admin` se niega; entrypoint con `-I`; ejecución con `subprocess` simulado (`shell=False`, entorno limpio); hash distinto rechazado; auditoría fallida → no ejecuta; autoaprobada marcada y notificada.
- **5:** cambio autorizado pasa a normal (todos los hallazgos del efecto) y solo esas claves entran en la baseline; el mismo cambio otra vez, o sin solicitud, da `OP-SIN-APROBAR`.
- **6:** PID reutilizado cancela; exclusiones respetadas; tope de suspensiones; `liberar` y `terminar` con señales simuladas.

## 5. Prueba de punta a punta en la VM (la hace el usuario)
1. **Snapshot de la VM antes de empezar.** Mantener abierta una segunda sesión de admin con `sudo -i` (no una sesión root directa: bastionlx no la acepta).
2. Crear dos usuarios de prueba: uno **sin ningún permiso** (solicitante) y otro miembro del grupo `bastionlx` (admin). Fijar `grupo_admin` en el TOML. (No usar `kali` como solicitante: tiene `sudo ALL`.)
3. Crear el buzón con permiso 1733 y reinstalar `/opt/bastionlx`.
4. **Hacer `init-baseline` al final de la preparación**, para que lo que se ha cambiado (grupos, ficheros de sudoers) entre en la baseline y no salte `SUDO-NOPASSWD-ALL`.
5. Casos: el solicitante intenta `usermod` directamente (falla por no tener sudo); pide el cambio con `bastionlx solicitar`; el admin ejecuta `pendientes`, `ver` y `aprobar` y el cambio se aplica solo; `scan` lo marca autorizado. Después un admin hace el mismo cambio a mano y `scan` da `OP-SIN-APROBAR`. Probar rechazo, que una pendiente de más de 7 días no se puede aprobar, autoaprobación, `incierta`, tope de 5, sesión root directa (debe negarse) y cuarentena.

## 6. Decisiones cerradas por el alumno
- Sin demonio: `sudo bastionlx aprobar ID` aprueba y ejecuta.
- Un solo componente privilegiado, los admins; los demás empleados no tienen permisos en bastionlx y piden por un buzón de ficheros.
- Admins = miembros del grupo del sistema `bastionlx`, varios, cuentas individuales; el grupo ya da root por sudo.
- Todo corre como root; la cuenta de usuario `bastionlx` y las ACL de sudoers se retiran **al final, en el bloque 7**.
- Ejecución automática al aprobar; el admin es de confianza y puede autoaprobarse con alerta.
- `SUDO_UID` falsificable: límite aceptado, sin `loginuid`.
- Sesión root directa: no vale como admin; solo `sudo`.
- Baseline: reconciliación parcial.
- Ruta fija de la base de datos: `/var/lib/bastionlx/bastionlx.db`.
- Cuarentena de procesos: decide el admin (`liberar` o `terminar`); desactivada por defecto.
- Solicitudes pendientes: sin estado `caducada`; con mas de 7 dias no se pueden aprobar y `rechazar_vencidas` las rechaza (por `sistema`) automaticamente en el primer acceso a las solicitudes tras vencer el plazo (no en el segundo exacto); nadie la llama desde fuera de `Solicitudes`. El rechazo se audita (`SOLICITUD-RECHAZADA-AUTO`) y actualiza el estado del usuario.
- `passwd`: solo `-l` y `-u`.
- Endurecimientos aceptados: `getgrouplist`, Python `-I`, objetivos humanos en `/home`, grupos privilegiados ampliados.

## 7. Límites conocidos (para la memoria)
- Quien tenga root puede saltarse el bloqueo; solo se detecta después (`OP-SIN-APROBAR`).
- Los admins son de confianza: si una cuenta de admin cae sin 2FA, cae el control. La Fase 4 añade su TOTP.
- `SUDO_UID` puede falsificarlo quien ya tiene `sudo ALL`; no se defiende.
- Un usuario local puede llenar el buzón o el disco (la ingesta limita lo que acepta, no el espacio).
- Sin `fanotify`, la contención de procesos es reactiva, no preventiva.
- La reconciliación parcial no detecta salir y volver a entrar en un grupo ya reconciliado.
- La cadena de hashes del log no impide que alguien con root la reescriba entera; solo la comparación con el ancla de syslog lo delata.
- Un `250 OK` de SMTP no garantiza la entrega del correo de alerta.

## Bloque 4b
Correcciones de seguridad tras la revision del bloque 4.
1. **Buzon no bloqueable** (`buzon.py`, `rutas.CUARENTENA`): lo que no se puede borrar ni ingerir no cuenta contra el lote de 200; va a `/var/spool/bastionlx/cuarentena` (root 0700, la crea el despliegue; si falta se omite sin fallar) con `rename` por `dir_fd` y nombre unico, sin borrado recursivo. Reparto por turnos entre uids (20 por uid y pasada, 200 en total); lo atascado en TRABAJO se trata igual. Alerta `BUZON-DESCARTE` por uid con el motivo "no ingerible".
2. **Privilegios por GID** (`catalogo.py`, `rules/motor.py`): un grupo es privilegiado si su GID es el de un grupo de `GRUPOS_PRIVILEGIADOS`, del grupo de admins o de un `%grupo` de sudoers (`Entorno.grupos_sudoers`, vacio y con aviso si no se puede leer). Un grupo con el GID del de admins se rechaza como el propio grupo de admins; `miembros_admin` usa `os.getgrouplist`. Un `useradd` con nombre de grupo privilegiado es critico, exista o no. La severidad se recalcula con datos completos en la ingesta (`pendientes`, como root) y en `aprobar` (si sube, se guarda y se audita).
3. **Sin recortes que oculten el objetivo**: log y alertas llevan el argv completo saneado y su hash; el detalle lleva operacion, objetivo, grupos, severidad y argv. Los listados muestran operacion, objetivo y grupos en columnas y solo recortan el comentario `-c`, por el centro; `ver` muestra el argv completo.
4. **Ejecutor**: `start_new_session`, `killpg(SIGKILL)` y espera al vencer el timeout, `cwd="/"`, `umask=0o022`; sigue `shell=False`, entorno limpio, stdin DEVNULL, 120 s, estado incierta.
5. **Auditoria**: un fallo del ancla tras el fsync solo avisa por stderr (`registrar` devuelve normalmente). `INTENTO-NO-AUTORIZADO`: como mucho una entrada por uid cada 5 minutos en el log (tabla `intentos` en la base, reloj inyectable); los repetidos van solo a syslog con contador; nunca falla el comando.
6. **Nombres**: la expresion de nombres se aplica con `fullmatch`; "juan\n", "juan\x00" y "JUAN" se rechazan por la propia expresion.

## Bloque 5
Efectos esperados, `OP-SIN-APROBAR` y reconciliacion parcial de la baseline (2.8). Diseno real:
- **Efecto = lista de huellas + claves** (`bastionado/efectos.py`). `efecto_esperado(validada, entorno)` parte del resultado de `catalogo.validar` y devuelve: `hallazgos` (regla, clave y huella; la huella sale de `motor.huella`, la misma funcion que usa el motor), `usuarios` y `grupos` (claves afectadas de la baseline), `miembros` (por grupo privilegiado, el unico usuario cuya entrada se autoriza) y `quitar` (baja). Solo depende de la operacion y de lo que es privilegiado (nombre, GID, grupo de admins, %grupos de sudoers), no de las membresias de antes o despues: se calcula igual al aprobar y en `resolver --ejecutada` (`efecto_de_argv`, sin revalidar). Un test compara el efecto de cada operacion con lo que genera el motor sobre estados antes y despues.
- **Un solo uso y ventana.** Se guarda en la columna `efecto` (JSON) con `guardado` y `consumido`. `Solicitudes.guardar_efecto` solo guarda si la solicitud esta `ejecutada` (al final de `aprobar` y en `resolver --ejecutada`; nunca para fallida, rechazada o incierta). `efectos_vigentes()`: no consumidos y guardados hace menos de `VENTANA_EFECTO` (7 dias, parametro `ventana_efecto`, reloj inyectable). `consumir_efecto` es atomico (`BEGIN IMMEDIATE`). `init-baseline` consume todos los vigentes.
- **`motor.comparar_con_efectos(actual, baseline, grupo_admin, efectos)`** (pura; `comparar` no cambia). Un hallazgo de usuarios o grupos cuya huella esta en un efecto vigente pasa a `normal` con `autorizado` = id de la solicitud; en `GRP-MIEMBROS-PRIV` los miembros nuevos deben ser los previstos. Devuelve `Comparacion(hallazgos, usados, reconciliar)`.
- **`OP-SIN-APROBAR`**: un hallazgo critico por usuario o grupo afectado con algun hallazgo de usuarios o grupos sin autorizar (`USR-NUEVO`, `USR-UID0-*`, `USR-GID-PRIV`, `USR-GRUPO-PRIV`, `GRP-NUEVO`, `GRP-GID0`, `GRP-MIEMBROS-PRIV`); el hallazgo original conserva su severidad. Huella estable por objeto. Sudoers, shadow y procesos no lo generan. Un efecto solo autoriza lo que predijo: un cambio extra sobre el mismo usuario o grupo salta.
- **Reconciliacion parcial** (`efectos.reconciliar_baseline`, llamada desde `scan`): se guarda una baseline nueva igual a la anterior salvo las claves de los efectos usados: se copia el estado actual de esos usuarios y grupos (o se quitan si ya no existen); en los grupos privilegiados solo se incorporan los miembros autorizados; una baja quita usuario, grupo privado y su nombre de las listas de miembros, y solo si ya no existen. Un usuario o grupo con algun hallazgo sin autorizar no se reconcilia. Con la lectura de usuarios incompleta no se reconcilia ni se consume. Se audita como `BASELINE-RECONCILIADA` (normal, con las claves). Los autorizados se registran en el log como `AUTORIZADO` (con `#ID`, normal: no se notifica). Salida de `scan`: `OP-SIN-APROBAR` es critico (3); lo autorizado no cuenta.
- **Limites conocidos**: (1) salir de un grupo y volver a entrar sin bastionlx, tras reconciliar, no se detecta (la baseline ya lo contiene; mismo caso: borrar a mano un usuario reconciliado y recrearlo igual). (2) Un efecto no observado en 7 dias caduca sin alerta. (3) Un efecto autoriza por huella (regla y clave): el mismo cambio hecho a mano en la ventana, antes del primer scan, queda cubierto; solo se distingue por miembro en `GRP-MIEMBROS-PRIV`. (4) Lo hecho por fuera sobre un usuario o grupo no se reconcilia y vuelve a saltar en cada scan hasta que el admin ejecute `init-baseline`; lo autorizado de ese mismo objeto tambien.

## Bloque 6
Cuarentena de procesos (2.7), reactiva, desactivada por defecto. Diseno real:
- **Configuracion**: `[cuarentena] activa = false` y `tope_por_scan = 5` (entero >= 1; `ConfigError` si el tipo o el valor no valen). Sin la clave o con `false`, `scan` se comporta exactamente como antes: no crea solicitudes ni envia senales.
- **Collector** (`collectors/procesos.py`): `ppid` y `create_time` se anaden a `_ATRIBUTOS` y al dict de cada proceso. No entran en los hallazgos del motor (que agrupa por exe y no los lee), ni en sus huellas.
- **`bastionado/cuarentena.py`**, con todo inyectable (`Sistema`: `info` = create_time/exe/status de psutil, `ppid`, `enviar` = os.kill, `reloj`):
  - `seleccionar(procesos, config, ancestros, pid_propio, omitir)` es pura: devuelve `(a_suspender, omitidos)`. Un proceso es candidato si es `PROC-EXE-TMP` o `PROC-EXE-BORRADO`; el borrado cuya ruta (sin ` (deleted)`) esta bajo `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/opt` o `/snap` no se suspende; si ademas esta en /tmp es `PROC-EXE-TMP`. Exclusiones: PID 1, hilos del kernel (pid 2, ppid 2 o sin exe), el propio proceso de bastionlx, sus ancestros (`ancestros_de`, la cadena de ppid), sus descendientes (por el arbol de ppid del propio listado) y nombre o exe que empiecen por `sshd` (cubre `sshd-session`). Tope: los primeros `tope_por_scan` por pid; el resto sale como omitido con motivo `tope` y `scan` emite UNA alerta agregada (`PROCESO-CUARENTENA-TOPE`, solo cuenta y pids).
  - Una solicitud por PID: `tipo = proceso`, solicitante `sistema` (uid 0), `argv` nulo, severidad `sospechoso`. El detalle va en la columna `efecto` (JSON, clave `proceso`: pid, nombre, exe, cmdline saneada y recortada a 200, usuario, create_time, regla); no cambia el esquema. `efectos_vigentes` lo ignora (no tiene `guardado` ni esta `ejecutada` con efecto de operacion).
  - **Identidad antes de cada senal** (`verificar`): create_time de psutil igual al guardado (tolerancia 1 s) y mismo exe. Si no coincide, si no se puede leer o si el proceso no existe, no se envia nada, la solicitud pasa a `fallida` (via `ejecutando`, para no tocar la tabla de transiciones) con el motivo en `resultado` y se alerta con `PROCESO-CUARENTENA-FALLIDA`. Un proceso ya parado no recibe otro SIGSTOP.
  - **scan** (tras comparar y alertar; no cambia el codigo de salida): `ya_gestionados` da la idempotencia (no se toca un pid con solicitud del mismo create_time en cualquier estado, ni uno ya parado; una pendiente cuyo proceso sigue sin parar se reintenta con la misma solicitud). `contener`: crea la solicitud, AUDITA `PROCESO-SUSPENDIDO` (sospechoso, con pid, exe, usuario y `hash_solicitud` = sha256 del id y el detalle) y solo entonces envia SIGSTOP (fail-closed: sin auditoria no se suspende, aviso por stderr, la solicitud queda pendiente y el siguiente scan reintenta). Despues notifica por los canales activos.
  - **`liberar ID` / `terminar ID`** (`decidir`, zona de administracion con la misma comprobacion de admin): solo tipo proceso y estado `pendiente`; audita ANTES de actuar (fail-closed), `pendiente -> ejecutando` (atomico), verifica identidad y envia SIGCONT o SIGKILL; `ejecutada` con `{"accion", "pid", "senal"}` o `fallida` (codigo 7). Actualiza el estado publico como el resto. `terminar` no pide confirmacion porque ningun otro comando del CLI la usa. `aprobar` y `rechazar` sobre un proceso se rechazan (codigo 1) con un mensaje que indica `liberar` o `terminar`; `liberar` y `terminar` sobre una operacion, igual, indicando `aprobar` o `rechazar`. `ver` y `pendientes` muestran pid, nombre, exe, usuario y regla, saneados.
- **Decisiones de diseno del alumno**:
  1. `PROC-EXE-BORRADO` solo se suspende si la ruta borrada no esta en directorios del sistema (tras un `apt upgrade` muchos demonios legitimos aparecen con el exe borrado); `PROC-EXE-TMP` siempre, salvo exclusiones.
  2. Las solicitudes de tipo proceso NO se rechazan solas a los 7 dias: `rechazar_vencidas` solo rechaza tipo `operacion` y `pendiente -> ejecutando` ignora `caduca` para el tipo proceso. Si no, el proceso quedaria congelado para siempre sin que nadie lo libere. Las de tipo operacion siguen igual.
- **Limites**: contencion reactiva (el proceso corre hasta el scan; `fanotify` y `noexec` en `/tmp` son la prevencion); la comprobacion de identidad y la senal no son atomicas (ventana minima, aceptada); el detalle de `PROC-EXE-TMP` que genera el motor sigue llevando el exe sin sanear (no se toca: los textos de la cuarentena si van saneados); la cuarentena no ve los procesos que otro usuario oculte con hidepid; un proceso en `T` por otra causa no se toca.

## Bloque 7
Despliegue. Todo se entrega en `despliegue/` y lo ejecuta el alumno a mano en la VM (nada de `sudo` ni cambios al sistema por parte de quien implementa). Diseno real:
- **`01-migrar-desde-fase2.sh`** (`set -eu`, root, `--dry-run`, idempotente, confirmacion `SI` antes de `setfacl -b` y `userdel`), en el orden exacto de 2.3: (a) `chown root:root` y modos de `/var/lib/bastionlx` (directorio 700, base y log 600) y mover `env` a `/etc/bastionlx/env` (root, 600); (b) `setfacl -R -b /etc/sudoers /etc/sudoers.d`; (c) `userdel bastionlx` y DESPUES `groupadd bastionlx`; (d) `usermod -aG bastionlx` para cada admin pasado como argumento. Valida los nombres de admin antes de tocar nada, rechaza `root` y `bastionlx`, y aborta si la cuenta tiene procesos.
- **`02-instalar.sh`** (mismas garantias): directorios (`/var/lib/bastionlx` 700; `pendientes` 1733; `trabajo` y `cuarentena` 700; `estado` 755; `/etc/bastionlx` 755), `config.toml` 644 desde `config.toml.example` solo si falta, venv NUEVO en `/opt/bastionlx` con `pip install` sin `-e` desde una copia temporal (el antiguo se aparta a `/opt/bastionlx.previo-FECHA`), propiedad root sin escritura para otros, comprobacion de `-I` con `head -1` e instalacion de `bastionlx-env`.
- **Hallazgo al ejecutarlo en la VM:** `pip` reemplaza la primera linea de los script-files (`#!python -I`) por `#!/opt/bastionlx/bin/python3` y descarta el `-I`. Solucion: `02-instalar.sh` reescribe la primera linea a `#!/opt/bastionlx/bin/python3 -I` tras el `pip install` (idempotente, tambien en `--dry-run`) y antes de la comprobacion con `head -1`.
- **`bastionlx-env`**: carga `/etc/bastionlx/env` (debe ser `0:0` modo 600, no enlace) y hace `exec` de `/opt/bastionlx/bin/bastionlx`: correo bajo `sudo` sin `SETENV` ni `env_keep`. Comprueba antes la sintaxis del fichero en un subproceso mudo para no volcar su contenido.
- No hay fichero de sudoers: los admins ya tienen `sudo` por su grupo.
- Ficheros de ejemplo: `config.toml.example`, `env.example` (valores falsos), `fstab-noexec.example` (`/tmp`, `/var/tmp`, `/dev/shm` con `noexec,nosuid,nodev` y como probarlo con `mount -o remount`; sugiere sistema de ficheros aparte para el buzon).
- Documentacion: `despliegue/README.md` (orden, reversion, advertencias) y `despliegue/PRUEBA-E2E.md` (guion de punta a punta; lo que exige 7 dias queda para los tests). `README.md` raiz actualizado al flujo nuevo.
- **Hallazgo de la prueba E2E (buzon 1733):** un usuario normal (uid 1001) obtenia "el buzon ... no es utilizable: Permission denied" al ejecutar `solicitar`. El buzon es root:root 1733: "otros" tiene escritura y paso pero NO lectura (a proposito, para que nadie liste las solicitudes ajenas), y `open(O_RDONLY|O_DIRECTORY)` exige lectura. Los tests no lo vieron porque corrian con un unico usuario, dueno del directorio temporal. Solucion: `solicitar` abre el buzon con `O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` (no necesita lectura), valida con `fstat` sobre ese descriptor (dueno, modo 1733, padres) y crea el fichero con `openat` (`dir_fd`), que admite descriptores O_PATH. La ingesta de root (`pendientes`) sigue abriendo con lectura para poder listar. Con O_PATH un enlace simbolico da ENOTDIR (se informa como tal). Tests con un directorio 0o1333/0o1313 (sin lectura ni para el dueno).
- **Orden de despliegue:** snapshot y segunda sesion `sudo -i` -> `01 --dry-run` -> `01` -> `02 --dry-run` -> `02` -> crear `/etc/bastionlx/env` -> `sudo bastionlx-env init-baseline` -> `PRUEBA-E2E.md` -> `noexec`.
- Tests: `tests/test_despliegue.py` y `tests/test_ascii.py` ampliado a `despliegue/`.
