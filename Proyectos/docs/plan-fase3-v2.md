# bastionlx · Plan de la Fase 3 (v2): bastionado activo (interceptación de operaciones sensibles)

Sustituye a `docs/plan-fase3.md` (v1). Incorpora la revisión de seguridad hecha sobre la v1 y las decisiones del alumno.
Fuente: MemoriaProyecto.md §0, §5 (flujo de bastionado activo), §6.1 (Fase 3, 10 días: "bloqueo preventivo funcional en VM de pruebas"), §6.2 y §7.

## 0. Reglas para quien implemente (Claude Code en la VM)

- Un bloque por encargo. Al terminar un bloque, para e informa. No empieces el siguiente sin que te lo pidan.
- **Nunca** ejecutes `sudo` ni modifiques `/etc`, `/opt`, `/var/lib/bastionlx`, usuarios, grupos o servicios del sistema. Lo que afecte al sistema se entrega como **fichero de ejemplo** en `despliegue/` y lo instala el usuario a mano.
- Sin commits. Castellano en código, comentarios y mensajes. Estilo del código existente: rutas y fuentes inyectables, dicts serializables, errores sin traceback, secretos nunca en logs ni en la base de datos.
- Tests con `pytest` sin tocar el sistema real (`tmp_path`, `monkeypatch`, ejecutores simulados). `.venv/bin/pytest -q` debe pasar al final de cada bloque.
- Código que toca privilegios (bloques 4 y 6): mínimo, sin dependencias nuevas, revisable línea a línea (MemoriaProyecto.md §2, punto 3).

## 1. Roles (decisión del alumno; léelo antes de diseñar nada)

| Rol | Quién | Qué puede hacer |
|---|---|---|
| **Admin de bastionlx = rol de seguridad** | **Una sola persona**, definida en la configuración (usuario concreto, no un grupo). | Aprobar o rechazar solicitudes; administrar la herramienta (`init-baseline`, `scan`, `show`, `verificar-auditoria`); resolver solicitudes `incierta`; decidir sobre procesos en cuarentena. **Es la raíz de confianza del sistema**: si no se puede confiar en él, el diseño carece de sentido. Se documenta como decisión de diseño, no como fallo. |
| **Solicitantes** | Cualquier usuario del equipo crítico que necesite un cambio de privilegios (por ejemplo, entrar en un grupo con `sudo`). Varios. Grupo del sistema `bastionlx-sol`. **No tienen `sudo` general.** | Solo `solicitar`, `listar` y `ver` sus propias solicitudes. Nada más. |

Consecuencias:
- **No existe un rol "operador que ejecuta".** El solicitante pide; el admin decide; **el sistema ejecuta automáticamente al aprobar**.
- "Seguridad" y "admin de bastionlx" son **la misma figura**. En el código usa un único concepto: `admin`.
- Un admin que pide un cambio para sí mismo puede aprobarlo él mismo (no hay segunda persona). Se marca `autoaprobada` en el log de auditoría y se notifica por syslog y email con severidad alta. No se bloquea.
- La Fase 4 añadirá el TOTP **del admin** al aprobar (protege su cuenta si se la roban). En la Fase 3 la aprobación es un comando ejecutado con su usuario; deja una interfaz `Aprobador` para que la Fase 4 encaje sin rehacer nada.

## 2. Decisiones de diseño

### 2.1 Mecanismo de interceptación: wrapper + sudoers de mínimo privilegio
- Los solicitantes no tienen `sudo` sobre `usermod`, `useradd`, etc. Solo pueden ejecutar `bastionlx-sol`, que únicamente crea y consulta solicitudes.
- El bloqueo lo garantiza `sudoers`, no la buena fe del usuario.
- `pam_exec` descartado como mecanismo (§6.2/§7): `usermod` ejecutado como root no pasa por PAM. Se documenta el motivo en la memoria.
- Plugin de Python de `sudo`: **descartado**. Se comprobó que `sudo` 1.9.17p2 en esta VM no trae `python_plugin.so`.
- Sustituir `/usr/sbin/usermod` por un wrapper (`dpkg-divert`): descartado, frágil.
- **Límite:** quien tenga `sudo ALL` o sea root puede saltarse el bloqueo; solo se le detecta después (`OP-SIN-APROBAR`, bloque 5). Los solicitantes no deben tener `sudo ALL`; en la VM de pruebas se usan usuarios de prueba sin sudo general (nunca `kali`, que tiene `sudo ALL`).

### 2.2 Tres puntos de entrada separados (corrige un fallo grave de la v1)
En la v1, la regla `sudo -u bastionlx bastionlx ...` daba a los solicitantes **todos** los subcomandos y opciones: con `init-baseline` podían borrar lo que se detecta, y con `--db`, `--config` o `--log` podían apuntar a otra base de datos, desactivar las alertas o verificar otro log.

| Programa | Quién lo usa | Subcomandos | Opciones |
|---|---|---|---|
| `bastionlx` (existente) | Admin | `init-baseline`, `scan`, `show`, `verificar-auditoria` | Las actuales |
| `bastionlx-sol` (nuevo) | Solicitantes, vía `sudo` | `solicitar`, `listar`, `ver` | **Sin `--db`, `--config` ni `--log`**: rutas absolutas fijas en el código |
| `bastionlx-admin` (nuevo) | Admin, vía `sudo` (root) | `aprobar`, `rechazar`, `resolver`, `liberar`, `terminar`, `pendientes` | Ninguna ruta configurable por el invocador |

- Rutas fijas (constantes): base de datos `/var/lib/bastionlx/bastionlx.db`, configuración `/etc/bastionlx/config.toml`, log de auditoría `/var/lib/bastionlx/auditoria.log`.
- Sudoers (solo ejemplos en `despliegue/`): a `%bastionlx-sol` solo `/opt/bastionlx/bin/bastionlx-sol` con ruta absoluta; al admin solo `/opt/bastionlx/bin/bastionlx-admin`. Argumentos acotados en sudoers; además el programa valida los suyos (un `[0-9]*` en sudoers deja pasar `1 --otra-cosa`).
- **Ejecución desde `/opt/bastionlx`** (propiedad de root, no escribible). Nunca desde una instalación editable de `~/Desktop`: root ejecutaría código escribible por el usuario.

### 2.3 Identidad y roles
- La identidad sale de `SUDO_UID`/`SUDO_USER`, pero **solo se acepta si el UID real es root** (un proceso `bastionlx` o root podría fijarlas a mano). Fuera de `sudo`, `os.getuid()`.
- Pertenencia a `bastionlx-sol` comprobada con `grp`/`pwd` (inyectables en tests), al solicitar y de nuevo al ejecutar.
- Admin = el usuario de `[bastionlx] admin = "..."` en el TOML. Si no está definido, `bastionlx-admin` se niega a funcionar.
- `bastionlx-sol` y `bastionlx-admin` no leen variables de entorno del invocador (entorno saneado).

### 2.4 Ciclo de vida de una solicitud (sin demonio)
Estados: `pendiente` → `ejecutando` → `ejecutada` | `fallida` | `incierta`; además `rechazada` y `caducada`.
- **Sin demonio.** El admin lanza `sudo bastionlx-admin aprobar ID`; ese mismo comando, ya como root, ejecuta la operación. No hay estado `aprobada` de espera.
- **Caducidad de pendientes: 1 hora** (configurable en el TOML). Una caducada no se puede aprobar.
- **Un solo uso:** el paso `pendiente` → `ejecutando` es atómico (`UPDATE ... WHERE id=? AND estado='pendiente' AND caduca > ahora`, comprobar `rowcount`).
- Se guarda el `argv` normalizado y su `sha256`; antes de ejecutar se recalcula y se revalida contra el catálogo (no se confía en lo guardado).
- **`incierta`:** si el proceso muere o se interrumpe tras pasar a `ejecutando`, no se sabe si se aplicó. Al abrir la base, o con `bastionlx-admin pendientes`, las solicitudes `ejecutando` con más de N minutos pasan a `incierta`, se alerta, y el admin la resuelve a mano con `resolver ID --ejecutada|--no-ejecutada`.
- **Auditoría fail-closed:** si no se puede escribir en el log de auditoría el paso a `ejecutando`, **no se ejecuta**. (En `scan` sigue siendo fail-open con código 6; aquí no.)
- **El log como prueba:** el ejecutor exige que la aprobación conste en el log de auditoría con cadena válida; no basta con la fila de la base. Así, quien comprometa solo la cuenta `bastionlx` no puede falsificar una aprobación.
- Cada transición se audita y se notifica por los canales de la Fase 2. Rechazos, caducidades, `incierta`, `autoaprobada` e intentos inválidos son alertas. `LogAuditoria.registrar` espera un dict de hallazgo (`severidad`, `regla`, `detalle`, `huella`): las transiciones se adaptan a esa forma, con huella que incluya id y estado. Severidades en minúscula como el código: `critico`, `sospechoso`, `normal`.
- **Bloqueo del log:** `_ultimo_hash` lee el fichero entero sin bloqueo. Con `scan` y el ejecutor escribiendo a la vez la cadena se puede bifurcar. Añadir `flock` (bloqueo exclusivo) en `LogAuditoria.registrar`.

### 2.5 Base de datos: usuario y permisos
- Una sola base, `/var/lib/bastionlx/bastionlx.db`, propiedad de `bastionlx`, modo 700. Tabla `solicitudes` en ella.
- **El ejecutor, aunque sea root, abre la base con el uid de `bastionlx`** (`os.seteuid`) y sube a root solo para el `subprocess`. Si root abre SQLite en ese directorio, crea `-journal`/`-wal` propiedad de root que `bastionlx` ya no puede abrir.
- Los solicitantes no leen la base directamente; `bastionlx-sol` accede por sudo como `bastionlx`.
- Esquema genérico desde el principio: columnas `id`, `tipo` (`operacion` | `proceso`), `solicitante` (uid y nombre), `argv` (nullable), `hash_argv`, `severidad`, `efecto`, `estado`, `creada`, `caduca`, `decidida_por`, `decidida`, `resultado` (código de salida). Reloj inyectable. Fechas ISO UTC (comparables como texto, como ya hace el store).

### 2.6 Catálogo de operaciones (lista blanca)
Rutas absolutas fijas, nunca `PATH`. Se usa `--` antes de los argumentos posicionales, y se rechaza cualquier argumento que empiece por `-` que no esté en la lista. Se rechazan `:` y saltos de línea en `-c`.

| Operación | Binario | Opciones permitidas |
|---|---|---|
| Alta de usuario | `/usr/sbin/useradd` | `-m`, `-s <shell de /etc/shells>`, `-G <grupos>`, `-c <comentario>`, nombre |
| Cambio de grupos | `/usr/sbin/usermod` | `-aG <grupos>`, `-G <grupos>`, `-g <grupo>`, `-L`, `-U`, nombre |
| Alta/baja en grupo | `/usr/bin/gpasswd` | `-a <usuario> <grupo>`, `-d <usuario> <grupo>` |
| Baja de usuario | `/usr/sbin/userdel` | `-r` opcional, nombre |
| Bloqueo/desbloqueo de cuenta | `/usr/bin/passwd` | **solo `-l` y `-u`**, nombre |

- **`passwd`: solo `-l` y `-u`** (decisión del alumno). Fijar la contraseña de otra persona queda fuera: sería interactivo en la terminal del admin, o obligaría a manejar una contraseña dentro de bastionlx, que está prohibido. Cada usuario cambia su propia contraseña con `passwd` sin pasar por bastionlx. Fijar la de un tercero lo hace el admin a mano.
- Se rechazan siempre: `-o`, `-u` con UID 0 o cualquier GID 0, `-R`/`--root`, `--prefix`, y operaciones sobre `root`.
- Nombres de usuario y grupo validados con `^[a-z_][a-z0-9_-]{0,31}$`; los grupos deben existir.
- Severidad calculada: **crítica** si toca un grupo de `GRUPOS_PRIVILEGIADOS` del motor. **Añadir `bastionlx-sol` a los grupos privilegiados** (quien entre en él se concede la capacidad de solicitar; el admin definido en el TOML se trata como cuenta privilegiada). `-g`, `-G` y `gpasswd` pasan por el cálculo de severidad.
- Edición de sudoers: **fuera de la Fase 3**.

### 2.7 Ejecutor (dentro de `bastionlx-admin aprobar`)
1. Comprueba que el que lanza es el admin (2.3), estado `pendiente`, no caducada.
2. Revalida `argv` contra el catálogo y recalcula el hash; verifica en el log de auditoría la cadena válida.
3. Audita el paso a `ejecutando` (fail-closed) y lo marca de forma atómica.
4. `subprocess.run(argv, shell=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}, close_fds=True, timeout=...)`. Sin lectura del entorno del usuario.
5. Guarda código de salida y estado final, audita y notifica.
6. **Un solo uso del efecto esperado** (ver 2.9).

### 2.8 Cuarentena de procesos (decisión del alumno: decide el admin)
- Desactivada por defecto (`[cuarentena] activa = false`).
- Cuando `scan` detecta `PROC-EXE-TMP` o `PROC-EXE-BORRADO` y la cuarentena está activa, crea una solicitud de `tipo = proceso` (solicitante: el sistema) y el ejecutor suspende el proceso con `SIGSTOP`.
- **El admin decide**: `sudo bastionlx-admin liberar ID` (`SIGCONT`, el proceso continúa y deja de alertar por esa huella) o `terminar ID` (`SIGKILL`).
- Antes de cada señal se comprueba que el PID sigue siendo el mismo proceso (`create_time` de psutil guardado en la solicitud); si no, se cancela y se alerta. **Hay que añadir `create_time` a los atributos del collector de procesos** (`_ATRIBUTOS` en `collectors/procesos.py`).
- Es una contención **reactiva** (actúa tras el `scan`), no preventiva: no cubre del todo el requisito del README ("bloquear la ejecución de procesos sospechosos hasta confirmación"). Se documenta el límite; `fanotify` queda como mejora futura. Prevención complementaria en `despliegue/`: montar `/tmp`, `/var/tmp` y `/dev/shm` con `noexec` (lo aplica el usuario).

### 2.9 Detección de bypass (§5, paso 7) y baseline
- Al ejecutarse una solicitud se guarda su **efecto esperado** (por ejemplo, "usuario X entra en el grupo sudo"), de **un solo uso**, vinculado a la solicitud y con ventana de tiempo.
- `motor.comparar(actual, baseline)` es hoy una función pura: pasarle los efectos como parámetro y actualizar `tests/test_motor.py`.
- En `scan`: si un hallazgo coincide con un efecto vigente, pasa a `normal` con referencia (`autorizado: #ID`) y el efecto se consume. Si no coincide, sigue crítico y se añade la regla crítica **`OP-SIN-APROBAR`** (cambio hecho por fuera de bastionlx).
- **La baseline no se regenera sola** (decisión del alumno): se reconcilia por efectos, sin tocarla. Regenerarla absorbería también cambios hechos por fuera.

### 2.10 Despliegue
- `pyproject.toml`: añadir scripts `bastionlx-sol` y `bastionlx-admin` (el repo hoy solo define `bastionlx`).
- Ficheros de ejemplo en `despliegue/`: `sudoers-bastionlx.example`, creación de grupos y usuarios de prueba, `fstab` con `noexec`.
- Fijar la ruta absoluta de la base de datos y de la configuración en `cli.py`/`config.py`; los programas privilegiados no aceptan `--db` ni `--config`.
- README: está desfasado (dice que solo está la Fase 1); actualizar Estado, roles, códigos de salida nuevos y el procedimiento de prueba.

## 3. Bloques de trabajo (~10 días)

| Bloque | Contenido | Ficheros principales | Días |
|---|---|---|---|
| 1 | Modelo de solicitudes (esquema genérico), estados, transiciones, caducidad de 1 h, paso atómico, `incierta`, reloj inyectable, `flock` en el log | `bastionado/solicitudes.py`, `baseline/store.py`, `alertas/auditlog.py` | 1,5 |
| 2 | Catálogo y validador de `argv`, severidad, grupos privilegiados ampliados | `bastionado/catalogo.py`, `rules/motor.py` | 1,5 |
| 3 | `bastionlx-sol` (solicitar, listar, ver), identidad por `SUDO_UID`, roles por grupo y admin del TOML, rutas fijas, interfaz `Aprobador` | `bastionado/roles.py`, `bastionado/aprobacion.py`, `bastionado/sol.py`, `pyproject.toml` | 1,5 |
| 4 | `bastionlx-admin` (aprobar con ejecución automática, rechazar, resolver, pendientes), apertura de la base con `seteuid`, auditoría fail-closed, autoaprobación marcada | `bastionado/admin.py`, `bastionado/ejecutor.py` | 2 |
| 5 | Efectos esperados, `OP-SIN-APROBAR`, reconciliación sin regenerar la baseline | `rules/motor.py`, `bastionado/efectos.py` | 1 |
| 6 | Cuarentena de procesos (`liberar`/`terminar`), `create_time` en el collector | `bastionado/cuarentena.py`, `collectors/procesos.py` | 1 |
| 7 | Despliegue, ficheros de ejemplo, guion de prueba de punta a punta, README | `despliegue/`, `README.md` | 1 |

## 4. Tests mínimos por bloque
- **1:** transiciones válidas e inválidas, caducidad (reloj inyectado), doble aprobación imposible (dos hilos), hash de `argv`, paso a `incierta`, escritura concurrente al log sin bifurcar la cadena.
- **2:** cada operación permitida; rechazo de `-o`, UID/GID 0, `root`, nombres inválidos, grupos inexistentes, opciones desconocidas, argumentos que empiezan por `-`, `:`/saltos de línea en `-c`, `passwd` sin `-l`/`-u`; severidad crítica para grupos privilegiados.
- **3:** un usuario fuera de `bastionlx-sol` no puede solicitar; un solicitante solo ve las suyas; `SUDO_UID` ignorado si el uid real no es root; ninguna opción de ruta aceptada.
- **4:** solo el admin del TOML aprueba; sin admin configurado se niega; ejecución con `subprocess` simulado (`shell=False`, entorno limpio); hash distinto rechazado; auditoría fallida → no ejecuta; autoaprobada marcada y notificada; la base se abre con el uid de `bastionlx` (simulado).
- **5:** cambio autorizado pasa a normal y consume el efecto; el mismo cambio otra vez, o sin solicitud, da `OP-SIN-APROBAR`.
- **6:** PID reutilizado cancela; `liberar` y `terminar` con señales simuladas.

## 5. Prueba de punta a punta en la VM (la hace el usuario)
1. **Snapshot de la VM antes de empezar.** Mantener una terminal root abierta mientras se instala el fichero de sudoers.
2. Crear el grupo `bastionlx-sol`, dos usuarios de prueba sin sudo general (uno solicitante y otro que hará de admin) y fijar el admin en el TOML.
3. Instalar el sudoers de ejemplo comprobándolo antes con `visudo -cf`.
4. Reinstalar `/opt/bastionlx`.
5. **Hacer `init-baseline` después del paso 3** (el fichero de sudoers dispara `SUDO-NOPASSWD-ALL` si no).
6. Casos: el solicitante intenta `sudo usermod -aG sudo X` directamente (debe fallar); solicita por bastionlx; el admin aprueba y se ejecuta solo; `scan` lo marca autorizado. Después `kali` hace el mismo cambio a mano y `scan` da `OP-SIN-APROBAR`. Probar rechazo, caducidad a la hora, autoaprobación, solicitud `incierta` y cuarentena.

## 6. Decisiones cerradas por el alumno
- Sin demonio: `sudo bastionlx-admin aprobar ID` aprueba y ejecuta.
- Ruta fija de la base de datos: `/var/lib/bastionlx/bastionlx.db`.
- Baseline reconciliada por efectos, sin regenerarla sola.
- Cuarentena de procesos: decide el admin (`liberar` o `terminar`); desactivada por defecto.
- Caducidad de solicitudes pendientes: 1 hora.
- `passwd`: solo `-l` y `-u`.
- Rol de seguridad = admin de bastionlx, único, de confianza.
- Ejecución automática al aprobar.

## 7. Límites conocidos (para la memoria)
- Quien tenga `sudo ALL` o root puede saltarse el bloqueo; solo se detecta después (`OP-SIN-APROBAR`).
- El admin de bastionlx es de confianza: si su cuenta cae sin 2FA, cae el control. La Fase 4 añade su TOTP.
- Sin `fanotify`, la contención de procesos es reactiva, no preventiva.
- La cadena de hashes del log no impide que alguien con root la reescriba entera; solo la comparación con el ancla de syslog lo delata.
- Un `250 OK` de SMTP no garantiza la entrega del correo de alerta.
