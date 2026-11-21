# bastionlx - Plan de la Fase 4 (v2): autenticacion propia con contrasena y TOTP, y sesiones

ESTADO: bloques 4.1 a 4.6 implementados; pendiente: revision de seguridad, prueba de punta a punta del alumno y regresion completa. Sustituye por completo a `plan-fase4.md` (v1), que planteaba el codigo TOTP por operacion y queda descartado.

Fuente: MemoriaProyecto.md (0: "segunda autorizacion mediante 2FA... en la propia herramienta"; 5: flujo de bastionado activo; 6.1: Fase 4; 6.2: servicio 2FA; 7). Punto de partida: Fase 3 completa (bloques 1 a 7), 754 tests, probada de punta a punta en la VM.

## 0. Reglas para quien implemente (Claude Code en la VM)

- Un bloque por encargo. Al terminar un bloque, para e informa. No empieces el siguiente sin que te lo pidan.
- Nunca ejecutes `sudo`, ni el programa real, ni `scan`, ni nada contra `/etc/bastionlx`, `/var/lib/bastionlx`, `/var/spool/bastionlx` u `/opt`. Solo tests con `tmp_path` y `monkeypatch`, y solo `.venv/bin/pytest`. Lo que afecte al sistema se entrega como guion o fichero de ejemplo en `despliegue/` y lo ejecuta el alumno.
- Todo en ASCII puro en codigo, tests, scripts y documentos nuevos: nada de acentos, n con tilde, c con cedilla, signos de apertura de interrogacion o exclamacion, ni ningun otro caracter no ASCII.
- Sin commits. Sin dependencias nuevas: el TOTP, el hash de contrasenas y las sesiones se hacen con la biblioteca estandar (`hmac`, `hashlib.scrypt`, `secrets`, `struct`, `base64`, `getpass`).
- SECRETOS: la contrasena, el codigo TOTP, el secreto TOTP, el hash de la contrasena y el token de sesion NUNCA aparecen en el log de auditoria, en la base de datos (salvo el hash SHA-256 del token y las marcas de estado), en alertas, correos, stderr, mensajes de error ni salidas de tests. Solo se muestra el secreto TOTP una vez, al dar de alta o reiniciar.
- Fail-closed: si no se puede verificar la autenticacion o la sesion (sin credenciales, fichero ilegible, sin terminal ni token, base de datos bloqueada o corrupta, reloj incoherente), el comando se niega.
- `.venv/bin/pytest -q` repetido 3 veces al final de cada bloque: todos los tests (754 ahora) deben pasar y de forma estable.

## 1. Modelo y alcance

Hoy un admin entra con `sudo` (su contrasena del sistema) y la herramienta solo comprueba que viene de `sudo` y que pertenece al grupo `bastionlx`. La Fase 4 anade autenticacion PROPIA de la herramienta:

- Primer factor: contrasena de bastionlx, distinta de la del sistema.
- Segundo factor: codigo TOTP de 6 digitos del movil del admin.
- Se presentan juntos en `login`. Si son correctos se abre una SESION. Mientras la sesion este vigente, el admin puede usar los comandos de administracion. Sin sesion, NINGUN comando de administracion funciona.
- `sudo` pasa a ser solo un mecanismo de elevacion, sin contrasena y restringido a un unico ejecutable (ver 2.1), de modo que una aplicacion grafica futura pueda invocarlo sin prompts.

Por que: una aplicacion grafica (Fase 5) no puede manejar un `sudo` interactivo, y la autenticacion no debe depender de como este configurado `sudo`.

## 2. Decisiones de diseno

### 2.1 Elevacion: sudo restringido
Fichero de ejemplo `despliegue/sudoers-bastionlx.example`, instalado en `/etc/sudoers.d/` tras `visudo -cf`:
`%bastionlx ALL=(root) NOPASSWD: /opt/bastionlx/bin/bastionlx-env`
Sin `SETENV` ni `env_keep` (el envoltorio ya carga el fichero de entorno del correo como root). Los miembros del grupo NO necesitan ni deben tener `sudo` general: asi no pueden leer `/etc/bastionlx/auth` ni la base de datos. Esto revierte la decision de la Fase 3 de "no hace falta sudoers" y cambia la hipotesis "el grupo tiene acceso root": un admin con `sudo` general sigue pudiendo saltarse la autenticacion (ver seccion 8).

### 2.2 Que requiere sesion y que no
Sin autenticarse funcionan SOLO: `solicitar` y `estado` (empleados, sin privilegios), `login`, y la ayuda (`-h`, `--help`). TODO lo demas de la zona de administracion exige sesion, incluido lanzar `bastionlx-env`: `pendientes`, `ver`, `aprobar`, `rechazar`, `resolver`, `revisar`, `liberar`, `terminar`, `scan`, `init-baseline`, `show`, `verificar-auditoria`, y los nuevos `logout`, `sesion`, `cambiar-clave`, `totp-reiniciar`. La puerta es una unica funcion que se ejecuta lo primero en el programa, antes de despachar cualquier subcomando de administracion (despues de `roles.comprobar_admin`, que sigue exigiendo root, `SUDO_UID` y grupo).

### 2.3 Alta y recuperacion de credenciales: solo root directo
Hoy la sesion root directa (`su -`, consola) se rechaza para todo. Pasa a permitirse UNICAMENTE para estos comandos de arranque y recuperacion, que no se pueden hacer de otra forma:
- `admin-alta USUARIO`: da de alta las credenciales de un miembro del grupo `bastionlx`. Pide la contrasena inicial dos veces (con la politica de 2.5), genera el secreto TOTP, lo muestra una vez en base32 en grupos de 4 y como URI `otpauth://totp/bastionlx:USUARIO?secret=...&issuer=bastionlx&algorithm=SHA1&digits=6&period=30`, y exige un codigo valido para confirmar que se copio bien antes de guardar. Se hace con el admin presente. Marca `debe_cambiar` (ver 2.8).
- `admin-reset USUARIO`: igual que el alta pero para un admin que ya tiene credenciales (perdida de movil o de contrasena). Cierra todas sus sesiones y pone a cero sus bloqueos.
- `admin-desbloquear USUARIO`: levanta un bloqueo del login.
- `admin-estado [USUARIO]`: dice si hay credenciales, si esta bloqueado y hasta cuando. Nunca muestra secretos ni hashes.
Todos se auditan con uid 0 y se alertan como criticos. Si todos los admins pierden las credenciales, se recupera con `admin-reset` desde root directo.

### 2.4 Verificacion del login
- Un intento presenta contrasena y codigo juntos, leidos de la terminal (`getpass`, de `/dev/tty`, sin eco). Nunca como argumento ni por variable de entorno. Sin terminal, solo con el modo token (2.9).
- SIEMPRE se evaluan los dos factores (sin cortocircuito), con comparaciones de tiempo constante (`hmac.compare_digest`), y el mensaje es siempre el mismo: "credenciales incorrectas". No dice cual fallo.
- TOTP: RFC 6238 (HOTP de RFC 4226), HMAC-SHA1, 6 digitos, paso de 30 s, secreto de 20 bytes aleatorios en base32. Se aceptan los pasos anterior, actual y siguiente (+-30 s). ANTI REUTILIZACION: se guarda el contador del ultimo paso aceptado y solo se acepta un contador estrictamente mayor.
- Contrasena: hash con `hashlib.scrypt` (N=32768, r=8, p=1, sal de 16 bytes, longitud 32, `maxmem` suficiente), guardado como cadena autodescrita `scrypt$N$r$p$sal_b64$hash_b64` para poder subir parametros. Comparacion con `hmac.compare_digest`.

### 2.5 Politica de contrasena (decision del alumno)
Solo ASCII imprimible sin espacios. Longitud de 12 a 128. Al menos 2 mayusculas, 2 minusculas, 2 numeros y 2 caracteres especiales (especial = ASCII imprimible que no es letra, numero ni espacio). Se aplica al dar de alta, resetear y cambiar. Mensaje de error que dice que regla falla sin repetir la contrasena. Criterio de NIST SP 800-63B: SIN cambio periodico obligatorio de contrasena ni de secreto TOTP; solo se cambian por perdida o sospecha de compromiso.

### 2.6 Bloqueo del login (decision del alumno)
Por usuario, guardado en la base de datos (cada comando es un proceso nuevo):
- 3 fallos seguidos: bloqueo de 5 minutos.
- Si al terminar esos 5 minutos vuelven 3 fallos seguidos: bloqueo de 1 hora, y cada nuevo bloqueo posterior tambien de 1 hora.
- Un login correcto pone a cero los fallos y los bloqueos.
- Durante un bloqueo no se evalua nada: se responde "cuenta bloqueada hasta HH:MM UTC".
- Cada fallo se audita y alerta (`LOGIN-FALLIDO`, sospechoso); cada bloqueo, `LOGIN-BLOQUEO` (critico). Estado: tabla `auth_estado(usuario, fallos, bloqueos, bloqueado_hasta, ultimo_paso_totp)`; toda comprobacion y actualizacion con `BEGIN IMMEDIATE` (dos intentos simultaneos no pueden reutilizar un codigo ni saltarse la cuenta).

### 2.7 Sesiones (decision del alumno)
- Caducan por inactividad a los 15 minutos y tienen un maximo absoluto de 4 horas desde el login. Cada comando de administracion autenticado renueva la inactividad. Reloj inyectable; si el reloj retrocede (ultima actividad en el futuro), la sesion se considera caducada.
- CLI: la sesion se liga al usuario y a su terminal (`SUDO_UID` y `SUDO_TTY`, que pone `sudo`), sin dejar fichero con el token. Refuerzo: se guarda tambien el `st_ctime_ns` del dispositivo de la terminal; si cambia (otra terminal reutiliza el mismo numero), la sesion no vale.
- Aplicacion grafica: token explicito (2.9).
- Tabla `sesiones(id, usuario, uid, tty, tty_ctime_ns, token_hash, creada, ultima_actividad)`; el token solo se guarda como SHA-256. Una sola sesion por usuario y terminal; un login nuevo desde la misma terminal sustituye a la anterior.
- Se invalidan TODAS las sesiones del usuario, incluida la actual, al cambiar la contrasena, reiniciar el TOTP o hacer `admin-reset` (practica de OWASP y NIST). Si el usuario deja el grupo `bastionlx`, la comprobacion de rol ya lo niega y sus sesiones se borran al verlas. `logout` cierra la actual; `logout --todas`, todas las del usuario.
- Cada alta de sesion, cierre y caducidad se audita (`LOGIN-OK`, `LOGOUT`, `SESION-EXPIRADA`, severidad normal). Un comando de administracion sin sesion se rechaza con "no hay sesion: haz login" y se audita como `SESION-RECHAZADA` (sospechoso) con limite de una entrada por usuario cada 5 minutos para no inundar el log.

### 2.8 Cambiar contrasena y reiniciar TOTP
- `cambiar-clave` (con sesion): pide la contrasena ACTUAL, despues la nueva dos veces (deben coincidir y cumplir 2.5). Cierra todas las sesiones del usuario. Se audita y alerta (`CLAVE-CAMBIADA`, critico).
- `totp-reiniciar` (con sesion): pide contrasena actual y codigo actual, genera secreto nuevo, lo muestra una vez y exige un codigo del nuevo secreto antes de guardarlo. Cierra todas las sesiones. Se audita y alerta (`TOTP-REINICIADO`, critico).
- `debe_cambiar`: tras `admin-alta` o `admin-reset`, la contrasena la conoce el root que la tecleo. El primer `login` abre una sesion restringida en la que SOLO funciona `cambiar-clave`; al cambiarla (con cierre de sesiones) el admin vuelve a entrar con la suya.

### 2.9 Modo token para la futura aplicacion grafica
`login --token` (sin `getpass`; lee contrasena y codigo del `stdin`, una linea cada uno) crea una sesion sin ligadura a terminal y escribe el token UNA vez por stdout. Despues, los comandos aceptan `--token-stdin` y leen el token de la primera linea de `stdin`. Mismos plazos de 15 minutos y 4 horas, mismos bloqueos. El modo token se implementa y prueba en la Fase 4; la aplicacion que lo use es de la Fase 5.

### 2.10 Almacenamiento
- Credenciales: un fichero por admin, `/etc/bastionlx/auth/USUARIO.cred`, JSON con version, cadena `scrypt$...`, secreto TOTP en base32, fecha de alta y `debe_cambiar`. Directorio `/etc/bastionlx/auth` root:root 0700, ficheros 0600, creados con `os.open(..., O_CREAT|O_EXCL|O_NOFOLLOW, 0o600)` y escritos de forma atomica (temporal en el mismo directorio y `rename`). Al leer: fichero regular, dueno root, modo 0600, sin enlaces, y nombre de usuario que cumple la expresion de nombres (sin separadores de ruta).
- Estado y sesiones en la base de datos (que es de root, 0600): solo marcas y hashes de token, nunca secretos.
- No hay interruptor para desactivar la autenticacion en produccion. Los tests existentes usan un autenticador falso inyectado desde `conftest.py`.

### 2.11 Interfaz y compatibilidad
Un `Autenticador` (clase base como `Aprobador`) con `exigir(args, admin)`; la implementacion real se usa en `cli.main`, y `conftest.py` instala una permisiva para los 754 tests existentes. `Aprobador` y `AprobadorDirecto` no cambian. Los codigos de salida actuales no cambian; los rechazos de autenticacion salen con 1, sin traceback.

## 3. Bloques de trabajo

| Bloque | Contenido | Ficheros principales |
|---|---|---|
| 4.1 | Nucleo puro: TOTP (RFC 6238 con la biblioteca estandar), politica de contrasena, hash y verificacion `scrypt` | `bastionado/totp.py`, `bastionado/clave.py` |
| 4.2 | Almacen: ficheros de credenciales con permisos estrictos, tabla `auth_estado`, anti reutilizacion atomica, bloqueo escalonado | `bastionado/credenciales.py`, `baseline/store.py` |
| 4.3 | Sesiones: tabla `sesiones`, crear, validar, renovar, caducar, revocar, ligadura a terminal y modo token | `bastionado/sesiones.py`, `baseline/store.py` |
| 4.4 | Comandos: `login`, `logout`, `sesion`, `cambiar-clave`, `totp-reiniciar`, y de root directo `admin-alta`, `admin-reset`, `admin-desbloquear`, `admin-estado`; prompts por terminal; auditoria y alertas | `bastionado/auth_cmd.py`, `cli.py`, `bastionado/roles.py` |
| 4.5 | Puerta unica de sesion para todos los comandos de administracion, estado `debe_cambiar`, autenticador falso para los tests existentes | `bastionado/autenticador.py`, `cli.py`, `tests/conftest.py` |
| 4.6 | Despliegue y prueba E2E: `/etc/bastionlx/auth`, sudoers de ejemplo, guion de migracion, README, plan | `despliegue/`, `README.md` |

## 4. Tests minimos por bloque

- 4.1: vectores del RFC 6238 (secreto ASCII "12345678901234567890", tiempos 59, 1111111109, 1111111111, 1234567890, 2000000000 y 20000000000; los 6 ultimos digitos de los codigos de 8 digitos del RFC); ventana +-1 y rechazo de +-2; codigos con letras, espacios o longitud incorrecta; secreto de 20 bytes aleatorio y distinto cada vez; URI otpauth; politica: casos que cumplen y uno por cada regla que incumple (longitud 11 y 129, 1 mayuscula, 1 minuscula, 1 numero, 1 especial, espacio, caracter no ASCII); el hash verifica la correcta y rechaza la incorrecta; sal distinta cada vez; parametros leidos de la cadena; la contrasena nunca aparece en excepciones ni en repr.
- 4.2: ficheros 0600 y directorio 0700 aun con umask 0; rechazo de enlace simbolico, modo distinto, dueno distinto o nombre con separadores; anti reutilizacion (mismo codigo dos veces falla, un paso anterior al ultimo falla); concurrencia con hilos (solo un login gana con el mismo codigo); bloqueo: 3 fallos dan 5 minutos, otros 3 dan 1 hora, un nuevo bloqueo tambien 1 hora, un acierto lo reinicia, durante el bloqueo ni el acierto vale, se desbloquea al pasar el tiempo (reloj inyectado); evaluacion de los dos factores siempre y mensaje identico; ningun secreto ni hash en la base de datos ni en el log (se busca el texto en todos los ficheros del test).
- 4.3: caducidad por 15 minutos de inactividad y por 4 horas absolutas con reloj inyectado, renovacion con cada uso, reloj que retrocede, ligadura a (uid, tty, ctime del dispositivo) y rechazo si cambia cualquiera, sesion en otra terminal o de otro uid, token: solo se guarda su SHA-256, token incorrecto, sesion unica por usuario y terminal, invalidacion de todas las sesiones, `logout` y `logout --todas`.
- 4.4: `login` correcto abre sesion y fallido cuenta; sin terminal y sin modo token se rechaza; modo token (lee del stdin, imprime el token una vez); `cambiar-clave` pide la actual, la nueva dos veces coincidentes y cumpliendo la politica, y cierra las sesiones; `totp-reiniciar` exige contrasena y codigo y confirma el secreto nuevo; `admin-alta`, `admin-reset`, `admin-desbloquear` solo desde root directo (con `SUDO_UID` o por `sudo` se rechazan) y solo para miembros del grupo; el secreto se muestra una sola vez y no aparece en stderr, log ni alertas; auditoria y alertas de cada evento sin datos sensibles; estado `debe_cambiar`.
- 4.5: cada subcomando de administracion se niega sin sesion, funciona con sesion y falla cerrado si la base de datos no esta disponible; `solicitar`, `estado`, `login` y `--help` funcionan sin sesion; `bastionlx-env` sin sesion no ejecuta nada util; sesion restringida por `debe_cambiar` solo permite `cambiar-clave`; limite de entradas `SESION-RECHAZADA`; los 754 tests existentes pasan con el autenticador falso.
- 4.6: sintaxis de scripts, ASCII, orden de pasos del guion de migracion, el sudoers de ejemplo pasa `visudo -cf` (comprobacion textual en tests), y `02-instalar.sh` crea `/etc/bastionlx/auth` con 0700 sin tocar lo existente.

## 5. Prueba de punta a punta en la VM (la hace el alumno)

Preparacion: snapshot de la VM, hora sincronizada en la VM y en el movil (`timedatectl`), una consola de root directo abierta (`su -` o consola de VirtualBox) por si hay que recuperar. Para demostrar el modelo con sudo restringido, usar una cuenta de prueba (`admin1`) en el grupo `bastionlx` y SIN el grupo `sudo`; `kali` conserva su `sudo` general para administrar el sistema.
1. Reinstalar con `02-instalar.sh`. Comprobar que los comandos de administracion se niegan sin sesion ("no hay sesion").
2. Desde root directo: `admin-alta admin1`. Copiar el secreto a la app, confirmar con un codigo. Comprobar el fichero (0600, root) y la entrada en el log.
3. Instalar el sudoers de ejemplo con `visudo -cf`. Comprobar que `admin1` no puede ejecutar `sudo cat /etc/bastionlx/auth/admin1.cred` ni `sudo ls /etc/bastionlx/auth`.
4. `admin1`: `sudo bastionlx-env pendientes` sin sesion: rechazado.
5. `admin1`: `login` con contrasena y codigo (la contrasena inicial). Sesion restringida: `pendientes` rechazado, `cambiar-clave` funciona; comprobar que rechaza claves que incumplen la politica. Tras cambiarla, `login` otra vez.
6. Con sesion: `pendientes`, `ver`, `aprobar` de una solicitud de prueba. Comprobar `sesion` (tiempo restante).
7. Fallos: contrasena mal, codigo mal, ambos: mismo mensaje. A los 3 fallos, bloqueo de 5 minutos (`LOGIN-BLOQUEO` en el log y correo). Un acierto durante el bloqueo se rechaza. Pasados los 5 minutos, 3 fallos mas dan 1 hora; `admin-desbloquear` desde root directo lo levanta.
8. Anti reutilizacion: dos `login` seguidos con el mismo codigo; el segundo falla.
9. Caducidad: dejar la sesion 15 minutos sin usar y comprobar que caduca (o acelerar con la configuracion de pruebas si el guion lo permite).
10. `cambiar-clave` y `totp-reiniciar`: las sesiones abiertas (incluida otra terminal) se cierran.
11. Otra terminal: la sesion de una terminal no vale en otra.
12. Modo token: `login --token`, y un comando con `--token-stdin`.
13. `solicitar` y `estado` de un empleado siguen funcionando sin autenticarse.
14. Sesion root directa: solo se admiten `admin-*`; `scan` desde root directo sigue rechazado.
15. Limpieza: borrar `admin1` y sus ficheros de credenciales; dejar el sudoers como se decida.

## 6. Orden de despliegue en la VM

Con la herramienta nueva instalada y SIN credenciales dadas de alta, NINGUN comando de administracion funciona. Orden seguro: snapshot y consola de root directo abierta, reinstalar con `02-instalar.sh`, `admin-alta` para cada admin, probar `login` y las operaciones, y solo entonces instalar el `sudoers` restringido y, si se decide, quitar el `sudo` general a los admins. Hasta instalar el sudoers, los admins siguen entrando por su `sudo` actual.

## 7. Que NO hace la Fase 4

- No exige codigo por cada operacion: la autenticacion es al iniciar sesion.
- No hay codigos de recuperacion de un solo uso ni QR en terminal: se recupera con `admin-reset` desde root directo; el alta muestra texto base32 y URI.
- No hay `scan` automatico ni proceso privilegiado permanente: los admins lanzan `scan` periodicamente a mano.
- No autentica a los empleados que usan `solicitar` y `estado`.
- No cambia el modelo de roles ni el catalogo de operaciones.
- La aplicacion grafica (Fase 5) no se implementa; solo se deja listo el modo token.

## 8. Modelo de amenaza y limites conocidos (para la memoria)

- LIMITE PRINCIPAL: las credenciales viven en el mismo equipo que protegen y las lee root. Con el sudoers restringido, los admins no son root y no pueden leerlas; con `sudo` general, un admin comprometido las lee o edita la base de datos y la autenticacion no le protege. Quien tenga root completo siempre puede saltarse cualquier control del propio equipo.
- La sesion es una ventana: mientras dura (hasta 15 minutos de inactividad o 4 horas), una terminal desatendida del admin puede ejecutar operaciones sin pedir nada. Es el mismo compromiso de comodidad que la cache de `sudo`, con ligadura a la terminal.
- `SUDO_UID` y `SUDO_TTY` los fija `sudo`; sin `SETENV` un usuario no puede falsificarlos, pero quien ya tiene root si.
- Un atacante con la sesion de un admin puede bloquear su `login` con fallos repetidos (denegacion de servicio contra esa cuenta). Queda registrado y alertado; `admin-desbloquear` lo levanta.
- Perder el movil exige `admin-reset` desde root directo.
- El secreto y la contrasena inicial se muestran o teclean en la consola de root directo con el admin presente: hay que hacerlo sin grabacion de pantalla.
- Deriva de reloj de mas de 30 s entre el movil y el equipo: el codigo falla.
- El `scan` ya no puede ser periodico automatico; su frecuencia depende de que los admins lo lancen.

## 9. Cambios sobre el planteamiento original que hay que explicar en la memoria final

Para cada uno: que decia el planteamiento, que se hizo y por que.
1. Interceptacion: se previo `pam_exec`; se uso solicitud por buzon y aprobacion del admin, porque `usermod` ejecutado como root no pasa por PAM.
2. Fuentes de datos: se previeron `auditd` y `watchdog`; se uso `psutil` y lectura directa de `/etc`.
3. Notificaciones: se previo webhook; solo se implementaron correo y syslog.
4. 2FA: se previo un segundo factor por operacion (flujo de la seccion 5 de la memoria); se hizo autenticacion propia con contrasena y TOTP al iniciar sesion, con sesion de 15 minutos de inactividad y maximo de 4 horas. Motivos: la aplicacion grafica no puede conducir un `sudo` interactivo, la autenticacion no debe depender de la configuracion de `sudo`, y los admins dejan de ser root general. El TOTP se implemento con la biblioteca estandar en lugar de `pyotp` para no anadir dependencias a codigo privilegiado.
5. Agente periodico: se previo un daemon de `systemd` que ejecute los checks; no hay ningun proceso privilegiado permanente, y los admins lanzan `scan` a mano y periodicamente.
6. Cuarentena de procesos: reactiva y desactivada por defecto, no bloqueo preventivo (que exigiria `fanotify` y un daemon).
7. Estrategia de uso de la IA: orquestacion de un agente en el equipo del alumno sobre otro agente en la VM, con herramientas acotadas y revision cruzada de seguridad; errores detectados y corregidos (ya recogidos en el registro).

## 10. Orden de ejecucion propuesto

Bloques 4.1 a 4.6, cada uno revisado por el alumno antes del siguiente. Tras el 4.5, revision de seguridad en solo lectura por un segundo agente, centrada en: puerta de sesion (que ningun subcomando de administracion se salte), ligadura a terminal, anti reutilizacion y bloqueo, fuga de secretos a logs y alertas, permisos de ficheros, modo token, estado `debe_cambiar` y comandos de root directo.

## 11. Resultado de la implementacion

Bloques 4.1 a 4.6 implementados. Pendiente: revision de seguridad, prueba de punta a punta del alumno (`despliegue/PRUEBA-E2E.md`, seccion 12) y regresion completa.

Ficheros nuevos de la Fase 4 en `src/bastionlx/bastionado/`: `totp.py`, `clave.py`, `credenciales.py`, `login.py`, `sesiones.py`, `auth_cmd.py`, `autenticador.py`. Ficheros modificados: `baseline/store.py` (tablas `auth_estado`, `sesiones` y `rechazos_sesion`), `bastionado/roles.py`, `cli.py`, `rutas.py` (`AUTH`) y `tests/conftest.py` (autenticador permisivo). Despliegue (4.6): `despliegue/sudoers-bastionlx.example`, `despliegue/03-instalar-sudoers.sh`, cambio aditivo en `despliegue/02-instalar.sh`, `despliegue/PRUEBA-E2E.md` (seccion 12), `despliegue/README.md` y `README.md`.

Tests nuevos en `tests/` (funciones `test_`, sin contar parametrizaciones; la asignacion a bloque es aproximada, por el nombre del fichero): `test_totp.py` (19) y `test_clave.py` (16) para 4.1; `test_credenciales.py` (26) y `test_login.py` (32) para 4.2; `test_sesiones.py` (52) para 4.3; `test_auth_cmd.py` (64) y `test_auth_capas.py` (17) para 4.4; `test_puerta_sesion.py` (64) para 4.5; `test_despliegue_fase4.py` para 4.6.

Desviaciones respecto al plan:
- Columna `restringida` en la tabla `sesiones` (marca la sesion abierta con `debe_cambiar`, en lugar de deducirla despues).
- Tabla `rechazos_sesion` para el limite de una entrada `SESION-RECHAZADA` por usuario cada 5 minutos.
- `verificar_clave_actual`: la contrasena actual que pide `cambiar-clave` cuenta para el bloqueo del login (un fallo ahi suma como un fallo de login).
- El reloj se lee despues de la entrada interactiva (contrasena y codigo), no antes, para que el tiempo que tarda el admin en teclear no falsee los plazos ni el paso TOTP.
- `login.py` separado de `credenciales.py` (verificacion y bloqueo en un modulo, almacenamiento de ficheros en el otro).
- Tope de memoria en la verificacion de hashes: `128*N*r <= 64 MiB`, para que una cadena `scrypt$...` manipulada no pueda agotar la memoria.
- Modo token limitado a `login`, `logout` y `sesion`, de forma provisional hasta la Fase 5; `cambiar-clave` y `totp-reiniciar` exigen terminal.
- Un comando denegado por sesion restringida (`debe_cambiar`) no renueva la inactividad de la sesion.
- `02-instalar.sh` conserva `set -eu` y anade `set -o pipefail` en una linea aparte, para no romper el test existente de la Fase 3 que exige `set -eu`.
