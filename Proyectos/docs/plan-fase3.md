# bastionlx · Plan de la Fase 3: bastionado activo (interceptación de operaciones sensibles)

Fuente: MemoriaProyecto.md §5 (flujo de bastionado activo), §6.1 (Fase 3, 10 días, entregable "bloqueo preventivo funcional en VM de pruebas"), §6.2 (módulo de interceptación) y §7. Requisito añadido en el README: bloquear procesos sospechosos hasta confirmación explícita.

## 0. Reglas para quien implemente (Claude Code en la VM)

- Trabaja por bloques: **un bloque por encargo**. Al terminar cada bloque, para e informa. No empieces el siguiente sin que te lo pidan.
- **Nunca** ejecutes `sudo`, ni modifiques `/etc`, `/opt`, `/var/lib/bastionlx`, usuarios, grupos o servicios del sistema. Todo lo que afecte al sistema se entrega como **fichero de ejemplo** en `despliegue/` y lo instala el usuario a mano.
- Sin commits. Castellano en código, comentarios y mensajes. Estilo del código existente: rutas y fuentes inyectables, dicts serializables, errores sin traceback, secretos nunca en logs.
- Tests con `pytest` para todo, sin tocar el sistema real (usa `tmp_path`, `monkeypatch` y ejecutores simulados). `.venv/bin/pytest -q` debe pasar al final de cada bloque.
- Código que toca privilegios (bloques 4 y 6): mínimo, sin dependencias nuevas, revisable línea a línea (§2 punto 3 de la memoria).

## 1. Qué cambia respecto a las Fases 1 y 2

Hasta ahora bastionlx **detecta** después. En la Fase 3 **impide antes**: una operación sensible solo se ejecuta si pasa por bastionlx y un responsable de seguridad la aprueba. La 2FA (TOTP) es la Fase 4; aquí la aprobación es una acción explícita de otra persona con rol de seguridad, detrás de una interfaz que la Fase 4 reforzará con TOTP sin rehacer nada.

## 2. Decisiones de diseño

### 2.1 Mecanismo de interceptación
| Opción | Veredicto |
|---|---|
| **Wrapper + sudoers de mínimo privilegio** | **Elegida.** Los operadores no tienen `sudo` sobre `usermod`, `useradd`, etc.; solo pueden ejecutar el ejecutor de bastionlx, que solo ejecuta solicitudes aprobadas. El bloqueo lo garantiza sudoers, no la buena fe del operador. |
| `pam_exec` (citado en §6.2/§7) | Descartado como mecanismo principal: `usermod`/`useradd` ejecutados como root no pasan por PAM, y en la pila PAM de `sudo` el comando no llega de forma fiable al script. Se documenta el motivo en la memoria. |
| Plugin de aprobación de `sudo` (API de plugins de sudo ≥ 1.9, plugins en Python) | Investigación opcional (medio día, bloque 7): sería el "hook" más limpio. Comprobar si el `sudo` de Kali trae `python_plugin.so`. No bloquea el resto. |
| Sustituir `/usr/sbin/usermod` por un wrapper (`dpkg-divert`) | Descartado: frágil con actualizaciones y fácil de saltar llamando al binario real. |

Consecuencia: el bloqueo **solo vale para usuarios sin `sudo ALL`**. En Kali, `kali` tiene `sudo ALL` (`kali-grant-root`), así que las pruebas usan un operador de prueba sin sudo general. Esto se documenta como límite: un administrador con root siempre puede saltarse la herramienta; para eso está la detección de bypass (bloque 5).

### 2.2 Roles e identidad
- Grupo `bastionlx-op`: puede **solicitar** y **ejecutar** sus propias solicitudes aprobadas.
- Grupo `bastionlx-seg`: puede **aprobar** y **rechazar**.
- **Separación de funciones**: nadie aprueba su propia solicitud (comparar UID del solicitante y del aprobador).
- Identidad: los comandos se invocan con `sudo -u bastionlx bastionlx ...` (la base de datos es de `bastionlx`, modo 700). La identidad real sale de `SUDO_UID`/`SUDO_USER`, que pone `sudo` y el usuario no puede falsificar sin `SETENV`. Fuera de `sudo`, se usa `os.getuid()`. La pertenencia a grupo se comprueba con `grp`/`pwd` (inyectables en tests).

### 2.3 Ciclo de vida de una solicitud
Estados: `pendiente` → `aprobada` | `rechazada` | `caducada` → `en_ejecucion` → `ejecutada` | `fallida`.
- Caducidad: una solicitud pendiente caduca a las 24 h; una aprobada, a los 15 min si no se ejecuta (configurable en el TOML).
- **Un solo uso**: el paso a `en_ejecucion` es atómico (`UPDATE ... WHERE id=? AND estado='aprobada' AND caduca > ahora`, comprobar `rowcount`). Evita doble ejecución y carreras.
- Se guarda el `argv` normalizado y su `sha256`; el ejecutor recalcula el hash y rechaza si no coincide.
- Cada transición se registra en el log de auditoría (cadena de hashes) y se notifica por los canales de la Fase 2. Rechazos, caducidades e intentos inválidos son **alertas**.

### 2.4 Catálogo de operaciones (lista blanca)
Nada fuera del catálogo se acepta. Rutas absolutas fijas, nunca `PATH`.
| Operación | Binario | Opciones permitidas |
|---|---|---|
| Alta de usuario | `/usr/sbin/useradd` | `-m`, `-s <shell de /etc/shells>`, `-G <grupos>`, `-c <comentario>`, nombre |
| Cambio de grupos | `/usr/sbin/usermod` | `-aG <grupos>`, `-G <grupos>`, `-g <grupo>`, `-L`, `-U`, nombre |
| Alta en grupo | `/usr/bin/gpasswd` | `-a <usuario> <grupo>`, `-d <usuario> <grupo>` |
| Baja de usuario | `/usr/sbin/userdel` | `-r` opcional, nombre |
| Cambio de contraseña | `/usr/bin/passwd` | nombre (interactivo: la contraseña la teclea el usuario en su terminal y **nunca** pasa por bastionlx), `-l`, `-u` |

- Se rechazan siempre: `-o`, `-u 0` o cualquier UID/GID 0, `--root`/`-R`, `--prefix`, y operaciones sobre `root`.
- Nombres de usuario y grupo validados con `^[a-z_][a-z0-9_-]{0,31}$`; los grupos deben existir.
- Cada solicitud lleva una **severidad** calculada (crítica si toca un grupo privilegiado de `GRUPOS_PRIVILEGIADOS` del motor), que se muestra al aprobador.
- Edición de sudoers: **fuera de la Fase 3** (requiere `visudo -c` y diff; se deja como mejora).

### 2.5 Ejecutor privilegiado
Punto de entrada separado, `bastionlx-ejecutor ID`, único comando que los operadores pueden lanzar con `sudo` (como root).
1. Lee la solicitud; comprueba estado, caducidad, que el que ejecuta es el solicitante, y el hash del `argv`.
2. Revalida el `argv` contra el catálogo (no confía en lo guardado).
3. Pasa a `en_ejecucion` de forma atómica.
4. Ejecuta con `subprocess.run(argv, shell=False, env={PATH mínimo, LANG=C.UTF-8}, close_fds=True)`, con un tiempo máximo, heredando la terminal solo para `passwd`.
5. Guarda código de salida y estado final, audita y notifica.
Sin argumentos libres, sin shell, sin lectura de variables de entorno del usuario.

### 2.6 Bloqueo de procesos sospechosos (requisito del README)
Bloquear la ejecución **antes** de que ocurra exige `fanotify` con permisos (`FAN_OPEN_EXEC_PERM`) en un demonio root: demasiado para 10 días y arriesgado. Propuesta en dos capas:
- **Prevención (despliegue):** montar `/tmp`, `/var/tmp` y `/dev/shm` con `noexec`. Ejemplo en `despliegue/`, lo aplica el usuario.
- **Contención (código):** modo `cuarentena`, desactivado por defecto en el TOML. Cuando `scan` detecta `PROC-EXE-TMP` o `PROC-EXE-BORRADO`, crea una solicitud especial de tipo `proceso`; el ejecutor (root) suspende el proceso con `SIGSTOP` y lo deja así hasta que seguridad decida `liberar` (`SIGCONT`) o `terminar` (`SIGKILL`). Se comprueba que el PID sigue siendo el mismo proceso (tiempo de inicio de psutil) antes de cada señal, para no matar un PID reutilizado.
- `fanotify` queda documentado como mejora futura en la memoria.

### 2.7 Detección de bypass (§5 paso 7)
- Al ejecutarse una solicitud, se guarda su **efecto esperado** (p. ej. "usuario X entra en grupo sudo").
- En `scan`, el motor cruza los hallazgos con los efectos de solicitudes ejecutadas: si coinciden, el hallazgo pasa a `normal` con referencia a la solicitud (`autorizado: #ID`); si no, sigue crítico y se añade la regla nueva **`OP-SIN-APROBAR`** (crítica): el cambio se hizo por fuera de bastionlx.
- Tras una ejecución autorizada, la baseline debe absorber el cambio: el ejecutor actualiza la baseline solo en lo afectado, o se ofrece `bastionlx actualizar-baseline` restringido a seguridad. (Decidir en el bloque 5.)

## 3. Bloques de trabajo (~10 días)

| Bloque | Contenido | Ficheros principales | Días |
|---|---|---|---|
| 1 | Modelo de solicitudes: tabla `solicitudes`, estados, transiciones, caducidad, paso atómico a `en_ejecucion` | `bastionado/solicitudes.py`, `baseline/store.py` | 1,5 |
| 2 | Catálogo y validador de `argv`, cálculo de severidad | `bastionado/catalogo.py` | 1,5 |
| 3 | CLI: `solicitar`, `listar`, `ver`, `aprobar`, `rechazar`; identidad por `SUDO_UID`; roles por grupo; separación de funciones; interfaz `Aprobador` para la Fase 4 | `bastionado/roles.py`, `bastionado/aprobacion.py`, `cli.py` | 1,5 |
| 4 | Ejecutor privilegiado `bastionlx-ejecutor`, auditoría y alertas de cada transición | `bastionado/ejecutor.py`, `pyproject.toml` | 2 |
| 5 | Detección de bypass: efectos esperados, `OP-SIN-APROBAR`, actualización de baseline | `rules/motor.py`, `bastionado/efectos.py` | 1 |
| 6 | Cuarentena de procesos (`SIGSTOP`/`SIGCONT`/`SIGKILL`) opcional | `bastionado/cuarentena.py` | 1 |
| 7 | Despliegue y prueba: `despliegue/sudoers-bastionlx.example`, grupos, `fstab` con `noexec`, guion de prueba de punta a punta, README; investigación del plugin de sudo | `despliegue/`, `README.md` | 1 |

## 4. Tests mínimos por bloque
- **1:** transiciones válidas e inválidas, caducidad, doble ejecución imposible, hash de `argv`.
- **2:** cada operación permitida; rechazo de `-o`, UID 0, `root`, nombres inválidos, grupos inexistentes, opciones desconocidas, inyección (`;`, espacios, saltos de línea en argumentos).
- **3:** operador no puede aprobar; seguridad no puede aprobar lo suyo; usuario sin grupo no puede nada; identidad desde `SUDO_UID`.
- **4:** ejecutor con `subprocess` simulado: solo ejecuta aprobadas y no caducadas, solo el solicitante, hash distinto rechazado, entorno limpio, `shell=False`, auditoría y notificación de cada resultado.
- **5:** cambio autorizado pasa a normal; el mismo cambio sin solicitud da `OP-SIN-APROBAR`.
- **6:** comprobación de PID reutilizado; señales simuladas.

## 5. Prueba de punta a punta en la VM (la hace el usuario)
1. **Snapshot de la VM antes de empezar.** Mantener una terminal root abierta mientras se instala el fichero de sudoers.
2. Crear grupos `bastionlx-op` y `bastionlx-seg`, un operador de prueba sin sudo general y un usuario de seguridad.
3. Instalar `despliegue/sudoers-bastionlx.example` con `visudo -cf` antes de copiarlo a `/etc/sudoers.d/`.
4. Reinstalar `/opt/bastionlx`.
5. Casos: el operador intenta `sudo usermod -aG sudo X` directamente (debe fallar); solicita por bastionlx; seguridad aprueba; el operador ejecuta; `scan` lo marca autorizado. Después, `kali` hace el mismo cambio a mano y `scan` da `OP-SIN-APROBAR`. Probar rechazo, caducidad y autoaprobación.

## 6. Decisiones pendientes del usuario
1. ¿Cuarentena de procesos (bloque 6) en la Fase 3, o se aplaza? Propuesta: sí, desactivada por defecto.
2. Caducidades: 24 h pendiente y 15 min aprobada. ¿Valen?
3. ¿`passwd` interactivo dentro del catálogo, o solo `-l`/`-u` en la Fase 3?
4. Tras una ejecución autorizada, ¿la baseline se actualiza sola o la actualiza seguridad a mano?

## 7. Límites conocidos (para la memoria)
- Un usuario con `sudo ALL` o root puede saltarse el bloqueo; solo se detecta después (`OP-SIN-APROBAR`).
- La aprobación de la Fase 3 se basa en la identidad de `sudo`; la Fase 4 añade el segundo factor.
- Sin `fanotify`, la contención de procesos es reactiva (tras el `scan`), no preventiva.
