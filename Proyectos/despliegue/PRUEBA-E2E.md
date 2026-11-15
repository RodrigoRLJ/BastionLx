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
