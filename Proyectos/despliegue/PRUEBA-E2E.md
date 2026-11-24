# Prueba de punta a punta (la ejecuta el alumno en la VM)

Cada paso indica **quien** lo ejecuta, el **comando** y el **resultado esperado**. Los textos esperados son los
mensajes clave: el formato exacto puede variar en espacios o fechas. Si un resultado no coincide, para y anotalo.

Convenciones:
- **admin** = `kali` (miembro del grupo `bastionlx`, con `sudo`). **empleado1** = usuario de prueba sin ningun permiso. **intruso1** = usuario de prueba con `sudo` pero fuera del grupo `bastionlx`.
- `B=/opt/bastionlx/bin/bastionlx` y `BE=/opt/bastionlx/bin/bastionlx-env`. Define las dos variables en tu shell o escribe las rutas completas.
- Los comandos de empleado1 se lanzan desde la terminal de kali con `sudo -u empleado1 ...` (no hace falta su contrasena).
- Antes de empezar, `/tmp` NO debe estar montado con `noexec` (el paso 20 ejecuta un binario desde `/tmp`). Aplica `fstab-noexec.example` al terminar.

## 0. Preparacion
1. **admin**: hacer el **snapshot de la VM** y dejar abierta una segunda terminal con `sudo -i`. Resultado: snapshot creado.
2. **admin**: `id kali`. Esperado: la lista de grupos incluye `bastionlx` y `sudo`.
3. **admin**: `getent passwd bastionlx` (debe NO mostrar nada: la cuenta se borro) y `getent group bastionlx` (debe mostrar el grupo con `kali`). `ls -ld /var/lib/bastionlx /var/spool/bastionlx/pendientes` (con sudo si hace falta). Esperado: `drwx------ root root` y `drwx-wx-wt root root` (1733).
4. **admin**: `head -1 /opt/bastionlx/bin/bastionlx`. Esperado: `#!/opt/bastionlx/bin/python3 -I` (lleva `-I`; `02-instalar.sh` reescribe el shebang porque `pip` descarta el `-I`). Cuando todo funcione, borrar `/opt/bastionlx.previo-FECHA` con `sudo rm -rf`.
5. **admin**: crear los usuarios de prueba:

        sudo useradd -m -s /bin/bash empleado1
        sudo useradd -m -s /bin/bash intruso1
        sudo usermod -aG sudo intruso1
        sudo passwd intruso1

   Esperado: sin errores; `id empleado1` no incluye `sudo` ni `bastionlx`; `id intruso1` incluye `sudo` y no `bastionlx`.
6. **empleado1**: `sudo -u empleado1 sudo -n true`. Esperado: falla (`empleado1 no esta en el fichero sudoers` o `se requiere contrasena`). Confirma que no tiene ningun permiso.
7. **admin**: `sudo $BE init-baseline`, luego `echo $?`. Esperado: se guarda la baseline y salida **0** (4 solo si algun collector no pudo leer algo: revisa el aviso). Se hace al final de la preparacion para que los usuarios de prueba ya esten dentro de la baseline.
8. **admin**: `sudo $BE scan; echo $?`. Esperado: `Sin desviaciones.` y salida **0**.

## 1. Solicitud, aprobacion y ejecucion
9. **empleado1**: `sudo -u empleado1 $B solicitar /usr/sbin/useradd -m -s /bin/bash nuevo1`. Esperado: `Solicitud enviada. Consulta su estado con 'bastionlx estado'.`, salida 0.
10. **empleado1**: `sudo -u empleado1 $B estado`. Esperado: `No tienes solicitudes registradas.` (todavia no la ha ingerido el admin).
11. **admin**: `sudo $BE pendientes`. Esperado: `Ingeridas: 1`, y un listado con la solicitud `#1` de `empleado1` (operacion alta, objetivo `nuevo1`).
12. **admin**: `sudo $BE ver 1`. Esperado: tipo `operacion`, solicitante `empleado1`, estado `pendiente`, `argv` completo y `hash_argv`.
13. **admin**: `sudo $BE aprobar 1; echo $?`. Esperado: `Solicitud #1: ejecutada...` y salida **0**. Comprobar: `id nuevo1` existe y `ls -d /home/nuevo1` existe.
14. **empleado1**: `sudo -u empleado1 $B estado`. Esperado: una linea `#1  ejecutada  <fecha>`.
15. **admin**: `sudo $BE scan; echo $?`. Esperado: lineas `[normal] USR-NUEVO: ... (autorizado: #1)` (y las de su grupo privado), `Baseline reconciliada parcialmente (solicitudes #1): ...` y salida **0** (todo autorizado, baseline reconciliada solo en esas claves).
16. **admin**: `sudo $BE scan; echo $?`. Esperado: `Sin desviaciones.` y salida **0** (el efecto era de un solo uso y la baseline ya lo contiene).

## 2. Rechazo
17. **empleado1**: `sudo -u empleado1 $B solicitar /usr/sbin/useradd -m rechazado1`.
18. **admin**: `sudo $BE pendientes` (anota el id, p. ej. 2) y `sudo $BE rechazar 2 --motivo "prueba de rechazo"; echo $?`. Esperado: `Solicitud #2 rechazada.` y salida **0**. `id rechazado1` debe fallar (no se creo).
19. **empleado1**: `sudo -u empleado1 $B estado`. Esperado: `#2  rechazada  <fecha>` (junto a la #1).

## 3. Autoaprobacion
20. **admin** (sin sudo, como cualquier usuario): `$B solicitar /usr/sbin/useradd -m auto1`. Esperado: `Solicitud enviada...`.
21. **admin**: `sudo $BE pendientes` y despues `sudo $BE aprobar 3; echo $?` (usa el id que salga). Esperado: la solicitud se ejecuta (salida **0**) y el mensaje lleva la marca **AUTOAPROBADA** (no se bloquea).
22. **admin**: `sudo grep AUTOAPROBADA /var/lib/bastionlx/auditoria.log | tail -1`. Esperado: una entrada `AUTOAPROBADA` de severidad critica. (Tambien debe llegar por syslog y correo.)
23. **admin**: `sudo $BE scan; echo $?`. Esperado: lo de `auto1` sale `normal (autorizado: #3)` y salida **0**.

## 4. Cambio hecho a mano: OP-SIN-APROBAR
24. **admin**: `sudo useradd -m manual1`.
25. **admin**: `sudo $BE scan; echo $?`. Esperado: `[critico] OP-SIN-APROBAR` para `manual1` (ademas de `USR-NUEVO`) y salida **3**.
26. **admin**: **correo**. Esta misma ejecucion (con `bastionlx-env`, critico) debe enviar el correo de alerta. Comprueba el buzon de `BASTIONLX_MAIL_PARA`: llega un correo con `OP-SIN-APROBAR`. Si no llega, mira stderr (el aviso nombra las variables que faltan, nunca la clave).
27. **admin**: protecciones del envoltorio. `sudo chmod 644 /etc/bastionlx/env`, `sudo $BE scan; echo $?`. Esperado: error `debe ser root:root con modo 600` y salida **1**, sin volcar contenido. Restaurar: `sudo chmod 600 /etc/bastionlx/env`.
28. **admin**: sin envoltorio el correo no tiene variables: `sudo $B scan` debe avisar de que faltan variables de correo (lista de nombres) y no enviarlo. Es lo esperado: por eso se usa `bastionlx-env`.
29. **admin**: asumir lo de `manual1`: `sudo $BE init-baseline; echo $?` (salida 0). Resultado: el siguiente `scan` vuelve a salir 0. (Esto tambien descarta los efectos pendientes.)

## 5. Quien NO es admin
30. **intruso1** (tiene sudo, no esta en `bastionlx`): `su - intruso1` (contrasena del paso 5) y `sudo $B pendientes; echo $?`. Esperado: error por stderr (no eres admin de bastionlx) y salida **1**. Sal con `exit`.
31. **admin**: `sudo grep INTENTO-NO-AUTORIZADO /var/lib/bastionlx/auditoria.log | tail -1`. Esperado: una entrada que nombra a `intruso1` y el comando `pendientes`. (Como mucho una por uid cada 5 minutos en el log; los repetidos solo van a syslog.)
32. **admin**: **sesion root directa**: `sudo su -` (o `su -` si root tiene contrasena), luego `env | grep SUDO` (no debe salir nada) y `/opt/bastionlx/bin/bastionlx scan; echo $?`. Esperado: rechazada, salida **1**: una sesion root sin `sudo` no actua como admin. `exit`.
33. **admin**: **`sudo -i`**: `sudo -i`, luego `echo $SUDO_UID` (muestra el uid de kali) y `/opt/bastionlx/bin/bastionlx scan; echo $?`. Esperado: SI vale (salida 0, `Sin desviaciones.`). `exit`.
34. **empleado1**: `sudo -u empleado1 $B scan; echo $?` y `sudo -u empleado1 $B pendientes; echo $?`. Esperado: ambos rechazados (no es root / no es admin), salida **1**. `solicitar` y `estado` siguen funcionando para el.

## 6. Auditoria
35. **admin**: `sudo $BE verificar-auditoria; echo $?`. Esperado: cadena integra, salida **0**.
36. **admin**: manipulacion. `sudo cp -p /var/lib/bastionlx/auditoria.log /root/auditoria.log.bak`, luego `sudo sh -c 'echo linea-falsa >> /var/lib/bastionlx/auditoria.log'`, luego `sudo $BE verificar-auditoria; echo $?`. Esperado: indica la primera linea afectada y salida **5**.
37. **admin**: restaurar (sin ejecutar nada mas que escriba el log entre medias): `sudo cp -p /root/auditoria.log.bak /var/lib/bastionlx/auditoria.log`, `sudo ls -l /var/lib/bastionlx/auditoria.log` (root:root, `-rw-------`) y `sudo $BE verificar-auditoria; echo $?`. Esperado: salida **0**. Borrar la copia: `sudo rm /root/auditoria.log.bak`.

## 7. Codigo de salida 6 (proceso sospechoso y log inaccesible)
No se usa un usuario nuevo: un usuario nuevo sin solicitud es ahora critico (`OP-SIN-APROBAR`, salida 3) y prevalece sobre el 6.
38. **admin**: `cp /bin/sleep /tmp/sleepx` y `/tmp/sleepx 600 &`. (Con `/tmp` sin `noexec`.)
39. **admin**: hacer el log inaccesible para root: `sudo chattr +i /var/lib/bastionlx/auditoria.log`.
40. **admin**: `sudo $BE scan; echo $?`. Esperado: `[sospechoso] PROC-EXE-TMP: ... /tmp/sleepx ...`, un aviso por stderr de que no se pudo escribir el log de auditoria y salida **6**.
41. **admin**: deshacer: `sudo chattr -i /var/lib/bastionlx/auditoria.log`, `kill %1`, `rm /tmp/sleepx`. Con `chattr` indisponible en el sistema de ficheros, deja este paso solo para los tests (`tests/test_scan_alertas.py`).

## 8. Comprobacion del entrypoint (-I) sin tocar el sistema
42. **admin** (sin sudo, en un directorio temporal y con red):

        T=$(mktemp -d) && python3 -m venv "$T/v" && mkdir "$T/src" && cp -r pyproject.toml README.md src scripts "$T/src/"
        "$T/v/bin/pip" install "$T/src" && head -1 "$T/v/bin/bastionlx"; rm -rf "$T"

   Esperado: la primera linea es `#!<ruta-del-venv>/bin/python -I` (o `python3 -I`). Sin red, anade `--no-build-isolation` (necesita `setuptools` en el venv).

## 9. Pasos que NO se pueden probar sin esperar 7 dias (solo con tests)
- Rechazo automatico de una pendiente de mas de 7 dias (`SOLICITUD-RECHAZADA-AUTO`, `decidida_por = "sistema"`): `tests/test_solicitudes.py` y `tests/test_buzon.py` (reloj inyectado).
- Descarte de ficheros del buzon de mas de 7 dias y caducidad de un efecto no observado (7 dias): `tests/test_buzon.py` y `tests/test_bloque5.py`.
- `incierta` por ejecucion colgada (timeout de 120 s y plazo de 10 minutos): `tests/test_ejecutor.py`.
- Tope de 5 pendientes por uid y alertas agregadas: `tests/test_buzon.py`.
Ejecuta `.venv/bin/pytest -q` en el repo para verlos pasar.

## 10. Cuarentena de procesos (reactiva; desactivada por defecto)
Necesita `/tmp` sin `noexec` (como el paso 38). Usa una segunda terminal de admin abierta con `sudo -i` por si algo sale mal.
43. **admin**: comprobar que por defecto no hace nada: `cp /bin/sleep /tmp/sleepq && /tmp/sleepq 600 &`, luego `sudo $BE scan; echo $?` y `ps -o pid,stat,cmd -C sleepq`. Esperado: `[sospechoso] PROC-EXE-TMP ...`, salida **2** y estado `S` (no parado): con la cuarentena inactiva `scan` solo avisa. `sudo $BE pendientes` no lista ninguna solicitud de proceso.
44. **admin**: activar la cuarentena con un tope bajo. Edita a mano `/etc/bastionlx/config.toml` (root) y anade:

        [cuarentena]
        activa = true
        tope_por_scan = 2

   Esperado: `sudo $BE scan; echo $?` sigue funcionando (un valor invalido daria `Error de configuracion`).
45. **admin**: lanzar el proceso de prueba (no es ancestro de nada): `pkill sleepq; /tmp/sleepq 600 &`, anotar `echo $!` y ejecutar `sudo $BE scan; echo $?`. Esperado: `[sospechoso] PROC-EXE-TMP ...`, la linea `Cuarentena: 1 suspendido(s), ...` y salida **2** (la cuarentena no cambia el codigo de salida).
46. **admin**: `ps -o pid,stat,cmd -p <pid>`. Esperado: estado **T** (parado). `sudo $BE pendientes` y `sudo $BE ver <ID>` (el ID sale en `pendientes`) muestran tipo `proceso`, pid, nombre, exe `/tmp/sleepq`, usuario y regla `PROC-EXE-TMP`. `sudo grep PROCESO-SUSPENDIDO /var/lib/bastionlx/auditoria.log | tail -1` muestra pid, exe, usuario y `hash_solicitud`.
47. **admin**: idempotencia: `sudo $BE scan; echo $?` otra vez. Esperado: no se crea otra solicitud (`pendientes` sigue mostrando una) ni se envia otra senal; el proceso sigue en **T**.
48. **admin**: `sudo $BE aprobar <ID>; echo $?` y `sudo $BE rechazar <ID>; echo $?`. Esperado: ambos fallan con salida **1** y un mensaje que indica usar `liberar` o `terminar`; el proceso sigue en **T**.
49. **admin**: liberar: `sudo $BE liberar <ID>; echo $?` y `ps -o pid,stat,cmd -p <pid>`. Esperado: salida **0**, estado `S` (continua); `sudo $BE ver <ID>` muestra estado `ejecutada` y resultado `{"accion": "liberar", ...}`. `sudo $BE liberar <ID>` otra vez da error (ya no esta pendiente). `sudo grep PROCESO-LIBERADO /var/lib/bastionlx/auditoria.log | tail -1` y `sudo $BE scan` no vuelven a parar ese proceso.
50. **admin**: repetir con terminar: `kill %1; cp /bin/sleep /tmp/sleepr && /tmp/sleepr 600 &`, anotar el pid, `sudo $BE scan`, comprobar estado **T** con `ps` y `sudo $BE pendientes`; luego `sudo $BE terminar <ID2>; echo $?` y `ps -p <pid>`. Esperado: salida **0** y el proceso ya no existe; `ver <ID2>` muestra `ejecutada` con `"accion": "terminar"` y `PROCESO-TERMINADO` en el log.
51. **admin**: PID reutilizado (simulado): lanzar `/tmp/sleepq 600 &`, `sudo $BE scan` (queda en **T**), `sudo kill -9 <pid>` y `sudo $BE liberar <ID3>; echo $?`. Esperado: salida **7**, mensaje `fallida` (el proceso ya no existe), ninguna senal enviada y `ver <ID3>` en estado `fallida`.
52. **admin**: proceso excluido (ancestro): `cp /bin/bash /tmp/bashq`, abrir `/tmp/bashq` y dentro de el `sudo $BE scan; echo $?`, y salir con `exit`. Esperado: sale `PROC-EXE-TMP` para `/tmp/bashq` pero esa shell NO se suspende (es ancestro de bastionlx): el comando termina con normalidad y `pendientes` no muestra ninguna solicitud de ese pid.
53. **admin**: tope (con `tope_por_scan = 2`): lanzar tres procesos de `/tmp` (`for i in 1 2 3; do cp /bin/sleep /tmp/sl$i && /tmp/sl$i 600 & done`) y `sudo $BE scan`. Esperado: `Cuarentena: 2 suspendido(s), ... 1 por encima del tope` y una alerta `PROCESO-CUARENTENA-TOPE` en el log; solo dos quedan en **T**. Liberarlos o terminarlos con `liberar`/`terminar` (`sudo $BE pendientes` da los ID) y `pkill -f /tmp/sl`.
54. **admin**: volver a desactivar la cuarentena: edita `/etc/bastionlx/config.toml` y pon `activa = false` (o borra la seccion `[cuarentena]`). Comprobar con un proceso nuevo de `/tmp` y `sudo $BE scan` que ya no se suspende. Limpiar: `pkill -f /tmp/sleep; pkill -f /tmp/sl; rm -f /tmp/sleepq /tmp/sleepr /tmp/sl1 /tmp/sl2 /tmp/sl3 /tmp/bashq`.
- Lo que exige esperar 7 dias (una solicitud de proceso NO se rechaza sola; las de operacion si) queda para los tests: `tests/test_cuarentena.py`.

## 11. Limpieza final
55. **admin**: anotar los uid de los usuarios de prueba para borrar sus ficheros de estado: `id -u empleado1`, `id -u kali` (el de kali se conserva; solo borra el de `empleado1`).
56. **admin**: borrar usuarios: `for u in empleado1 intruso1 nuevo1 manual1 auto1; do sudo userdel -r "$u"; done` (los avisos de buzon de correo inexistente son normales). `rechazado1` nunca se creo.
57. **admin**: `sudo rm -f /var/spool/bastionlx/estado/<uid-de-empleado1>.json` y `rm -f /tmp/sleepx`.
58. **admin**: `sudo $BE init-baseline` (la baseline ya no debe incluir a los usuarios borrados) y `sudo $BE scan; echo $?`. Esperado: salida **0**.
59. **admin**: el log de auditoria **no se borra**: es la evidencia de la prueba. Si se quiere un despliegue limpio, restaurar el snapshot del paso 1.
60. Solo ahora, si todo salio bien: aplicar `fstab-noexec.example` y probar `cp /bin/true /tmp/p && /tmp/p` (debe dar `Permission denied`).

## 12. Fase 4: autenticacion propia (contrasena y TOTP)
Prueba de punta a punta de la autenticacion propia (plan de la Fase 4, seccion 5). Cada paso lleva el **comando**, el **resultado esperado** y el **evento de auditoria** que debe quedar en `/var/lib/bastionlx/auditoria.log` (se mira desde `kali`, que conserva su `sudo` general: `sudo grep EVENTO /var/lib/bastionlx/auditoria.log | tail -3`).

**Los secretos los eliges tu y NO los pegues en ninguna parte**: ni la contrasena, ni el secreto TOTP, ni la URI otpauth, ni el codigo de 6 digitos, ni el token de sesion. No van en este documento, ni en notas, ni en capturas, ni en chats, ni en el historial de la shell. Teclealos solo en la terminal, sin grabacion de pantalla. Esta seccion no contiene ninguno y no debe contenerlos.

### Preparacion previa
1. **Snapshot de la VM** antes de empezar. Es la reversion completa.
2. **Hora sincronizada** en la VM y en el movil: en la VM, `timedatectl` debe decir `System clock synchronized: yes`; en el movil, hora automatica. Una deriva de mas de 30 s hace fallar el codigo.
3. **Consola de root directo abierta** (`su -` en otra terminal o la consola de VirtualBox) por si hay que recuperar: `admin-reset`, `admin-desbloquear` y quitar el sudoers solo se pueden hacer desde ahi o con el `sudo` general de `kali`.
4. **Cuenta de prueba `admin1`** en el grupo `bastionlx` y SIN el grupo `sudo` (`kali` conserva su `sudo` general para administrar el sistema):

        sudo useradd -m -s /bin/bash admin1
        sudo usermod -aG bastionlx admin1
        id admin1

   Esperado: `id admin1` incluye `bastionlx` y no incluye `sudo`. Para abrir una terminal de `admin1` sin su contrasena: `sudo -iu admin1` desde `kali`.
5. Rutas completas (el programa no esta en el `PATH`): `B=/opt/bastionlx/bin/bastionlx` y `BE=/opt/bastionlx/bin/bastionlx-env`. Comandos de administracion: `sudo $BE ...`. Comandos `admin-*`: **solo desde root directo**, con la ruta real `/opt/bastionlx/bin/bastionlx admin-... USUARIO` (con `sudo` se rechazan).
6. Aplicacion TOTP en el movil lista (cualquiera que admita SHA1, 6 digitos y 30 s).

### Pasos
**F4-1. Reinstalar y comprobar que sin sesion no funciona nada.** Desde `kali`: `sudo ./despliegue/02-instalar.sh`; despues `ls -ld /etc/bastionlx/auth` y `sudo $BE pendientes; echo $?`.
Esperado: `/etc/bastionlx/auth` es `drwx------ root root`; `pendientes` falla con `no hay sesion: haz login` y salida **1**. Log: `SESION-RECHAZADA` (como mucho una entrada cada 5 minutos por usuario).

**F4-2. Alta de credenciales de `admin1` desde root directo.** En la consola de root directo, con el alumno presente: `/opt/bastionlx/bin/bastionlx admin-alta admin1`. Pide la contrasena inicial dos veces (politica: ASCII imprimible sin espacios, 12 a 128 caracteres, al menos 2 mayusculas, 2 minusculas, 2 numeros y 2 especiales), muestra el secreto TOTP en base32 en grupos de 4 y la URI otpauth **una sola vez**, y exige un codigo valido para confirmar. Copia el secreto a la aplicacion del movil y confirma con el codigo.
Esperado: termina bien. `ls -l /etc/bastionlx/auth` muestra `admin1.cred` como `-rw------- root root`. `/opt/bastionlx/bin/bastionlx admin-estado admin1` dice que hay credenciales y que no esta bloqueado, sin secretos ni hashes. Log: `ADMIN-ALTA` (critico, uid 0).

**F4-3. Instalar el sudoers restringido (solo ahora).** Desde `kali`: `sudo ./despliegue/03-instalar-sudoers.sh --dry-run` y luego `sudo ./despliegue/03-instalar-sudoers.sh`. Despues, como `admin1`: `sudo cat /etc/bastionlx/auth/admin1.cred` y `sudo ls /etc/bastionlx/auth`.
Esperado: el guion valida con `visudo -cf` e instala `/etc/sudoers.d/bastionlx` (`root:root` 440). Los dos comandos de `admin1` **fallan** (`sorry, user admin1 is not allowed to execute ...`): con el sudoers restringido solo puede lanzar `bastionlx-env`. Un segundo `03-instalar-sudoers.sh` dice que ya es identico. Si no hubiera credenciales, el guion se negaria. Aqui el sudoers va antes de probar el login porque `admin1` no tiene otro `sudo`; en un despliegue real los admins ya entran por su `sudo` actual y el login se prueba antes de instalar el sudoers (ver `despliegue/README.md`).

**F4-4. Sin sesion, rechazado.** Como `admin1`: `sudo $BE pendientes; echo $?`.
Esperado: `no hay sesion: haz login`, salida **1**. Log: `SESION-RECHAZADA`.

**F4-5. Primer login y sesion restringida.** Como `admin1`: `sudo $BE login` (pide contrasena y codigo, sin eco). Despues `sudo $BE pendientes` y `sudo $BE cambiar-clave` (prueba antes una clave que incumpla la politica, p. ej. demasiado corta o sin especiales).
Esperado: `Sesion abierta para admin1 (...)` y el aviso de que debe cambiar la contrasena; `pendientes` falla con `debes cambiar la clave: ejecuta cambiar-clave`; `cambiar-clave` pide la actual y la nueva dos veces, rechaza las claves que incumplen y nombra la regla sin repetir la clave; al cambiarla dice `Contrasena cambiada. Se han cerrado todas tus sesiones: haz login de nuevo.` Haz `sudo $BE login` otra vez con la nueva (espera al siguiente codigo del movil, ver F4-8). Log: `LOGIN-OK`, `SESION-RECHAZADA` (restringida), `CLAVE-CAMBIADA` (critico), `LOGIN-OK`.

**F4-6. Con sesion.** Como `admin1`: crea antes una solicitud con `$B solicitar /usr/sbin/useradd -m prueba4`; despues `sudo $BE pendientes`, `sudo $BE ver ID`, `sudo $BE aprobar ID` y `sudo $BE sesion`.
Esperado: los comandos funcionan; `sesion` muestra `usuario: admin1`, `modo: terminal ...`, `restringida: no`, `caduca por inactividad en: ...` (15 minutos) y `caduca por maximo absoluto en: ...` (4 horas). Cada comando autenticado renueva la inactividad.

**F4-7. Fallos y bloqueo.** Con la sesion cerrada (`sudo $BE logout`), repite `sudo $BE login` tres veces mal: contrasena mal, codigo mal, y las dos mal. Despues un cuarto intento con los datos **correctos**.
Esperado: los tres fallos dan el mismo mensaje `credenciales incorrectas`; al tercero, `cuenta bloqueada hasta HH:MM UTC` (5 minutos). El intento correcto durante el bloqueo tambien se rechaza. Pasados los 5 minutos, tres fallos mas dan un bloqueo de **1 hora**. Desde root directo: `/opt/bastionlx/bin/bastionlx admin-estado admin1` muestra el bloqueo y `/opt/bastionlx/bin/bastionlx admin-desbloquear admin1` lo levanta. Log: `LOGIN-FALLIDO` (sospechoso), `LOGIN-BLOQUEO` (critico; llega el correo) y `ADMIN-DESBLOQUEO` (critico).

**F4-8. Anti reutilizacion del codigo.** Con la sesion cerrada, `sudo $BE login` con un codigo valido; `sudo $BE logout`; y otro `sudo $BE login` con **el mismo codigo** (dentro de los mismos 30 s).
Esperado: el primero entra; el segundo falla con `credenciales incorrectas` (un codigo ya usado no vale; hay que esperar al siguiente). Log: `LOGIN-OK` y despues `LOGIN-FALLIDO`. No encadenes 3 fallos seguidos: bloquearias la cuenta.

**F4-9. Caducidad.** Con sesion abierta, deja la terminal 15 minutos sin usar y ejecuta `sudo $BE sesion; echo $?`.
Esperado: `no hay sesion: haz login`, salida **1**. Log: `SESION-EXPIRADA` (normal) y `SESION-RECHAZADA`. El maximo absoluto de 4 horas no se prueba a mano (solo con tests y reloj inyectado: `tests/test_sesiones.py`).

**F4-10. `cambiar-clave` y `totp-reiniciar` cierran todas las sesiones.** Abre sesion en dos terminales de `admin1` (`sudo -iu admin1` y `sudo $BE login` en cada una). En la primera: `sudo $BE totp-reiniciar` (pide contrasena actual y codigo actual, muestra el secreto nuevo una vez y exige un codigo del secreto nuevo; actualiza la aplicacion del movil). Despues, en la segunda, `sudo $BE sesion`. Repite con `sudo $BE cambiar-clave`.
Esperado: `Secreto TOTP reiniciado. Se han cerrado todas tus sesiones: haz login de nuevo.`; la segunda terminal recibe `no hay sesion: haz login`. Log: `TOTP-REINICIADO` y `CLAVE-CAMBIADA` (criticos). Ademas, `sudo $BE logout` cierra la sesion actual y `sudo $BE logout --todas` todas las del usuario (log: `LOGOUT`).

**F4-11. Otra terminal.** Con sesion en la terminal A, abre otra terminal B de `admin1` y ejecuta `sudo $BE sesion`.
Esperado: en B, `no hay sesion: haz login` (la sesion va ligada a usuario y terminal); en A sigue valiendo. Log: `SESION-RECHAZADA`.

**F4-12. Modo token.** Solo `login`, `logout` y `sesion` admiten token por ahora; `cambiar-clave` y `totp-reiniciar` exigen terminal. Es un limite provisional hasta la aplicacion grafica de la Fase 5. En una terminal de `admin1`: `TOKEN=$(sudo $BE login --token)` y teclea la contrasena en una linea y el codigo en la siguiente (con `--token` no hay `getpass`: se leen de stdin y pueden verse en pantalla, asi que hazlo sin grabacion y sin nadie mirando). El token se imprime **una sola vez**: guardalo solo en la variable, sin `echo`. Despues: `printf '%s\n' "$TOKEN" | sudo $BE sesion --token-stdin` y `printf '%s\n' "$TOKEN" | sudo $BE logout --token-stdin`.
Esperado: `sesion` muestra `modo: token`; tras `logout` el mismo token ya no vale (`no hay sesion: haz login`). Log: `LOGIN-OK` y `LOGOUT`. Al terminar: `unset TOKEN`.

**F4-13. Empleados sin autenticarse.** Como `empleado1` (o cualquier usuario sin sudo): `$B solicitar /usr/sbin/useradd -m auto4` y `$B estado`.
Esperado: funcionan sin sesion ni login. `solicitar`, `estado`, `login` y la ayuda (`-h`) son lo unico que no exige sesion.

**F4-14. Root directo.** En la consola de root directo: `/opt/bastionlx/bin/bastionlx admin-estado` y `/opt/bastionlx/bin/bastionlx scan; echo $?`.
Esperado: `admin-estado` lista a `admin1` sin secretos; `scan` se **rechaza** con salida **1**: desde root directo solo valen `admin-alta`, `admin-reset`, `admin-desbloquear` y `admin-estado`. Con `sudo`, los `admin-*` tambien se rechazan.

**F4-15. Limpieza.** Desde root directo: `userdel -r admin1` y `rm /etc/bastionlx/auth/admin1.cred` (solo ese fichero; no borres el directorio). Deja el sudoers instalado o quitalo (`rm /etc/sudoers.d/bastionlx`) segun se decida. Comprueba con `ls -l /etc/bastionlx/auth`.
Esperado: `admin1` y su `.cred` desaparecen. El log de auditoria no se borra: es la evidencia (`verificar-auditoria` exige sesion de un admin con credenciales). Si se quiere un despliegue limpio, restaura el snapshot.

### Eventos de auditoria de la Fase 4
`LOGIN-OK`, `LOGIN-FALLIDO`, `LOGIN-BLOQUEO`, `LOGOUT`, `SESION-EXPIRADA`, `SESION-RECHAZADA`, `CLAVE-CAMBIADA`, `TOTP-REINICIADO`, `ADMIN-ALTA`, `ADMIN-RESET`, `ADMIN-DESBLOQUEO`. `ADMIN-RESET` no sale en los pasos anteriores: pruebalo con `/opt/bastionlx/bin/bastionlx admin-reset admin1` desde root directo (como `admin-alta`, pero para quien ya tiene credenciales: cierra sus sesiones y pone a cero los bloqueos; vuelve a exigir `cambiar-clave` en el primer login). Ninguno lleva contrasenas, codigos, secretos, hashes ni tokens: si ves alguno, para y anotalo.

### Resultados
| Paso | Que se prueba | OK | Fallo | Notas |
|---|---|---|---|---|
| F4-1 | Reinstalar; sin sesion se niega; `/etc/bastionlx/auth` 0700 | [ ] | [ ] | |
| F4-2 | `admin-alta admin1`; fichero 0600; `ADMIN-ALTA` | [ ] | [ ] | |
| F4-3 | Sudoers con `visudo -cf`; `admin1` no lee `auth` | [ ] | [ ] | |
| F4-4 | `pendientes` sin sesion rechazado | [ ] | [ ] | |
| F4-5 | Login, sesion restringida, `cambiar-clave` y politica | [ ] | [ ] | |
| F4-6 | `pendientes`, `ver`, `aprobar` y `sesion` con sesion | [ ] | [ ] | |
| F4-7 | Fallos, bloqueo de 5 minutos y de 1 hora, `admin-desbloquear` | [ ] | [ ] | |
| F4-8 | Anti reutilizacion del codigo | [ ] | [ ] | |
| F4-9 | Caducidad a los 15 minutos | [ ] | [ ] | |
| F4-10 | `cambiar-clave` y `totp-reiniciar` cierran todas las sesiones | [ ] | [ ] | |
| F4-11 | La sesion no vale en otra terminal | [ ] | [ ] | |
| F4-12 | `login --token` y `--token-stdin` | [ ] | [ ] | |
| F4-13 | `solicitar` y `estado` sin autenticarse | [ ] | [ ] | |
| F4-14 | Root directo: solo `admin-*`; `scan` rechazado | [ ] | [ ] | |
| F4-15 | Limpieza | [ ] | [ ] | |

## 13. Fase 5: aplicacion grafica (bastionlx-gui)
Prueba manual de la GUI en la VM. Misma regla que la seccion 12: **los secretos los eliges tu y NO los pegues en ninguna parte** (ni contrasena, ni secreto TOTP, ni codigos, ni token): ni en este documento, ni en notas, ni en capturas. El secreto TOTP nuevo se anota SOLO a mano en la aplicacion del movil; la GUI no lo copia al portapapeles ni ofrece copiarlo.

### Preparacion previa
1. **Snapshot de la VM** y **consola de root directo abierta** (`su -` o consola de VirtualBox): es la salida si un cambio de contrasena o de TOTP sale mal (`/opt/bastionlx/bin/bastionlx admin-reset admin1` y `/opt/bastionlx/bin/bastionlx admin-desbloquear admin1`, solo desde ahi).
2. Estado de la seccion 12: `admin1` con credenciales dadas de alta, en el grupo `bastionlx` y sin `sudo` general, con el sudoers restringido instalado (F4-3) y la aplicacion de codigos del movil con su secreto. **Hora sincronizada** (F4-prep 2).
3. `python3 -c "import tkinter"` sin error (si falla: `sudo apt install python3-tk`) y una pantalla: la consola grafica de la VM. La GUI se abre como `admin1`: lo mas simple es iniciar sesion grafica como `admin1`; si prefieres seguir con `kali`, en su sesion grafica `xhost +SI:localuser:admin1` y, en la terminal de `admin1` (`sudo -iu admin1`), `export DISPLAY=:0`.
4. Para el paso de Solicitudes, `empleado1` (seccion 0, paso 5) o cualquier usuario sin permisos que pueda lanzar `$B solicitar`.
5. Cada codigo TOTP vale una vez (anti reutilizacion): entre dos entradas seguidas espera al siguiente codigo (30 s). No encadenes 3 fallos de login: bloquearias la cuenta.

### Pasos
**G-1. Lanzador.** `head -1 /opt/bastionlx/bin/bastionlx-gui` y, como root (`sudo /opt/bastionlx/bin/bastionlx-gui; echo $?`).
Esperado: `#!/opt/bastionlx/bin/python3 -I` y, como root, el mensaje `no se debe ejecutar como root` con salida **1** y ninguna ventana. Sin pantalla (`env -u DISPLAY /opt/bastionlx/bin/bastionlx-gui; echo $?`) dice que no hay pantalla (`DISPLAY`), salida **1**.

**G-2. Login.** Como `admin1`, con pantalla: `/opt/bastionlx/bin/bastionlx-gui`. Primero UN intento con la contrasena mal y un codigo cualquiera de 6 digitos; despues, con los datos correctos.
Esperado: ventana de login con `Usuario del sistema: admin1`; el intento malo dice `credenciales incorrectas` y deja vacios los dos campos (el codigo se valida de 6 digitos antes de enviarse); el correcto abre la ventana principal (o la pantalla restringida, G-3) con el usuario, la cuenta atras y las pestanas Solicitudes, Historico, Sistema y Cuenta. Log: `LOGIN-FALLIDO` y `LOGIN-OK`.

**G-3. Pantalla restringida (solo si la cuenta es nueva o viene de `admin-reset`).** Debe verse `Debes cambiar la contrasena antes de continuar`. Prueba una contrasena que incumpla la politica y despues una valida.
Esperado: la politica fallida muestra la regla incumplida sin repetir la contrasena y vacia los tres campos; la valida vuelve al login con `Contrasena cambiada. Entra de nuevo.`. Log: `CLAVE-CAMBIADA`.

**G-4. Solicitudes.** Desde otra terminal, como `empleado1`: `$B solicitar /usr/sbin/useradd -m guia1` y `$B solicitar /usr/sbin/useradd -m guia2`. En la GUI, pestana Solicitudes (carga la lista al abrirla; despues solo con Actualizar).
Esperado: salen las dos pendientes; al elegir una se ve el detalle. Aprobar la primera: aparece un dialogo de confirmacion (Cancelar por defecto; Escape cancela); al confirmar, la linea de estado dice que se ejecuto y `id guia1` existe. Rechazar la segunda con un motivo: `id guia2` falla. Log: `AUTOAPROBADA` no sale (aprueba `admin1`, no el solicitante).

**G-5. Historico.** Pestana Historico: Consultar con Regla `LOGIN-OK` y Limite `5`; despues un Desde invalido (`2026-13-45`); despues "Verificar cadena".
Esperado: la tabla muestra como mucho 5 filas `LOGIN-OK`, mas recientes primero, con el detalle de la fila elegida; el valor invalido solo da un mensaje en la linea de estado (no llama al nucleo); la cadena sale INTEGRA. Si se manipula el log a mano (paso 36), saldria ROTA con la linea afectada.

**G-6. Sistema.** Pestana Sistema: "Ver baseline", "Ver hallazgos" y "Inicializar baseline...". En el primer dialogo, Confirmar; en el segundo, escribir `baseline` en minusculas y despues pulsar Cancelar.
Esperado: la baseline y los hallazgos salen en la tabla (la pestana no ejecuta nada al abrirse); con `baseline` en minusculas el boton Ejecutar sigue deshabilitado; al cancelar NO se ejecuta nada (la linea de estado no dice `Baseline N guardada`). Solo con `BASELINE` exacto se ejecutaria: no lo hagas salvo que quieras regenerar la baseline.

**G-7. Cuenta: estado de la sesion.** Pestana Cuenta: "Actualizar estado".
Esperado: usuario `admin1`, sesion restringida `no`, inactividad cercana a 15:00 y maximo cercano a 4:00:00 (valores del nucleo), y el texto que explica que la cuenta atras de la barra superior es local y orientativa. No hay llamadas al abrir la pestana ni periodicas.

**G-8. Cuenta: cambiar contrasena.** "Cambiar contrasena...": el dialogo muestra la politica (12 a 128 caracteres, ASCII imprimible sin espacios, 2 mayusculas, 2 minusculas, 2 numeros y 2 especiales). Prueba (a) la actual mal, (b) la nueva y su repeticion distintas, (c) una nueva que incumpla la politica y (d) una valida. Como mucho DOS intentos fallidos con la actual mal.
Esperado: cada fallo muestra su motivo en el dialogo (`credenciales incorrectas`, `las contrasenas no coinciden`, la regla de la politica) sin repetir nunca una contrasena y deja los tres campos vacios; (d) cierra todas las sesiones y vuelve al login con `Contrasena cambiada. Entra de nuevo.`. Entra con la nueva (siguiente codigo). Log: `CLAVE-CAMBIADA` (critico).

**G-9. Cuenta: reiniciar TOTP y ABORTAR.** "Reiniciar TOTP...": contrasena actual y codigo actual, Continuar. Con el secreto a la vista: intenta seleccionarlo con el raton (no se puede), comprueba que no hay boton de copiar ni QR y que baja la cuenta atras de 5 minutos. Anota el secreto SOLO si quieres comprobar la forma (8 grupos de 4); NO lo anadas al movil todavia. Cancela (repite despues con Escape y con la X de la ventana).
Esperado: el secreto sale una sola vez, en grupos de 4, con el aviso `Se muestra una sola vez...`; al cancelar, el dialogo se cierra, la pestana avisa de que NO se ha cambiado nada y la sesion sigue abierta (Actualizar estado funciona). El movil sigue valiendo con el secreto de siempre (como el codigo ya se uso, espera al siguiente para el proximo login). Log: NO sale `TOTP-REINICIADO`. Opcional: deja el dialogo abierto 5 minutos sin escribir: se cierra solo avisando del plazo agotado y de que no se cambio nada.

**G-10. Cuenta: reiniciar TOTP completo.** Con la consola de root directo a mano. "Reiniciar TOTP...", Continuar, anota el secreto A MANO como cuenta nueva en la aplicacion del movil (sin copiar), escribe primero un codigo erroneo y despues el correcto.
Esperado: el codigo erroneo dice `Codigo incorrecto. Intentos restantes: 2` y vacia el campo; el correcto cierra todas las sesiones y vuelve al login con `TOTP reiniciado. Entra de nuevo con el codigo nuevo.`; entras con el codigo del secreto nuevo. Log: `TOTP-REINICIADO` (critico). Variante (cuenta de prueba, no la unica): tres codigos erroneos seguidos cierran el dialogo con aviso de que no se ha cambiado nada y el secreto antiguo sigue valiendo.

**G-11. Una sola llamada a la vez.** Con el dialogo de reiniciar TOTP abierto, intenta usar el resto de la ventana (otras pestanas, "Cerrar sesion").
Esperado: el dialogo es modal y los botones de la ventana principal estan deshabilitados mientras esta abierto; al cerrarlo se habilitan.

**G-12. Cerrar sesion.** En la pestana Cuenta, "Cerrar sesion" (vuelve al login con `Sesion cerrada`); entra otra vez y prueba "Cerrar todas mis sesiones". Despues entra, y cierra la ventana con la X de la ventana principal.
Esperado: las tres formas cierran la sesion en el nucleo. Log: tres `LOGOUT` (desde `kali`: `sudo grep LOGOUT /var/lib/bastionlx/auditoria.log | tail -3`).

### Resultados
| Paso | Que se prueba | OK | Fallo | Notas |
|---|---|---|---|---|
| G-1 | Lanzador con `-I`; se niega como root y sin pantalla | [ ] | [ ] | |
| G-2 | Login correcto e incorrecto; campos vaciados | [ ] | [ ] | |
| G-3 | Pantalla restringida y cambio de contrasena inicial | [ ] | [ ] | |
| G-4 | Solicitudes: lista, detalle, aprobar y rechazar con confirmacion | [ ] | [ ] | |
| G-5 | Historico: filtros, filtro invalido y verificar cadena | [ ] | [ ] | |
| G-6 | Sistema: baseline, hallazgos y cancelar `init-baseline` | [ ] | [ ] | |
| G-7 | Cuenta: estado real de la sesion | [ ] | [ ] | |
| G-8 | Cuenta: cambiar contrasena (errores y exito) | [ ] | [ ] | |
| G-9 | Cuenta: reiniciar TOTP y abortar (Cancelar, Escape, X, plazo) | [ ] | [ ] | |
| G-10 | Cuenta: reiniciar TOTP completo y tres codigos erroneos | [ ] | [ ] | |
| G-11 | Exclusion: nada mas funciona con el dialogo abierto | [ ] | [ ] | |
| G-12 | Cerrar sesion, cerrar todas y cerrar la ventana | [ ] | [ ] | |
