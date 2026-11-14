# bastionlx
Herramienta forense rutinaria y bastionado activo para sistemas Linux críticos. Diseño en MemoriaProyecto.md.

## Estado
Fase 1 (MVP forense de solo lectura): collectors, motor de reglas y CLI hechos.

## Requisitos para la Fase 3
- Bloquear la ejecución de procesos sospechosos hasta confirmación explícita del usuario.

## Códigos de salida
`scan` e `init-baseline` devuelven (prioridad 1 > 3 > 6 > 4 > 2 > 0):

| Código | Significado |
|---|---|
| 0 | Sin desviaciones y verificación completa |
| 1 | Error de uso (p. ej. no hay baseline) |
| 2 | Hallazgos sospechosos y ninguno crítico |
| 3 | Al menos un hallazgo crítico |
| 4 | Algún collector registró errores (p. ej. permiso denegado en sudoers) y no hay críticos: verificación incompleta |
| 6 | Solo `scan`: no se pudo escribir el log de auditoría. Prevalece sobre 4, 2 y 0, pero un hallazgo crítico (3) lo supera; en ese caso el aviso de auditoría se imprime igualmente por stderr. Los hallazgos se imprimen y notifican igualmente |

`verificar-auditoria [--log RUTA]` devuelve 0 si la cadena de hashes del log de auditoría es íntegra, 5 si está rota (también con bytes no UTF-8 o líneas corruptas; indica la primera línea afectada y el motivo) y 1 si el log no existe o no se puede leer (p. ej. sin permisos; se imprime la ruta y el motivo por stderr, sin traceback). Sin `--log` usa `auditoria.ruta` de la configuración (`--config` o el TOML por defecto); si se indica, `--log` tiene prioridad.

`scan` imprime `Verificación incompleta: <fuentes no leídas>` en lugar de `Sin desviaciones.` si hubo errores. `init-baseline` guarda la baseline igualmente, avisa de que es incompleta y sale con 4.

## Configuración de alertas
Tras comparar, `scan` selecciona los hallazgos a notificar (críticos siempre; sospechosos solo la primera vez), los envía a los canales activos, escribe cada uno en el log de auditoría (cadena de hashes, con ancla por syslog) y, solo si algún canal entregó, marca como vistos los sospechosos. Un canal que falla solo genera un aviso en stderr; el código de salida no cambia. La excepción es el log de auditoría: si no se puede escribir, `scan` avisa por stderr y sale con 6.

### Variables de entorno (correo)
Los secretos **nunca** van en ficheros ni en el repo. Solo se definen nombres aquí:

- `BASTIONLX_SMTP_HOST`, `BASTIONLX_SMTP_USUARIO`, `BASTIONLX_SMTP_CLAVE`, `BASTIONLX_MAIL_DE`, `BASTIONLX_MAIL_PARA` (lista separada por comas): obligatorias. Si falta alguna, el aviso lista sus nombres. `BASTIONLX_MAIL_DE` y cada dirección de `BASTIONLX_MAIL_PARA` se validan antes de conectar (parte local, un solo `@`, dominio con punto, sin espacios ni saltos de línea); si alguna no es válida, el error nombra la variable y la dirección.
- Si el servidor rechaza las credenciales (o corta la conexión durante el login), el aviso indica que para Gmail hace falta una contraseña de aplicación de 16 caracteres sin espacios; nunca incluye la clave.
- `BASTIONLX_SMTP_PORT`: opcional, 587 por defecto.
- `BASTIONLX_SMTP_INSEGURO=1`: opcional; sin ella STARTTLS es obligatorio y se verifica el certificado. Con ella se permite enviar sin cifrar y se avisa por stderr.

Se envía un único correo por scan con todos los hallazgos seleccionados, críticos primero.

### Fichero TOML opcional
Ruta por defecto `/etc/bastionlx/config.toml`, o `bastionlx --config RUTA scan`. No admite secretos: si contiene claves llamadas `clave`, `password`, `token` o `secret`, se rechaza.

    [auditoria]
    ruta = "/var/lib/bastionlx/auditoria.log"

    [syslog]
    direccion = "/dev/log"        # o "host:514" (UDP)

    [alertas]
    email = true                  # por defecto false
    syslog = true                 # por defecto true

El directorio del log debe existir y ser escribible por el usuario que ejecuta `scan` (p. ej. `sudo install -d -o bastionlx -m 750 /var/lib/bastionlx`).

### Variables de entorno bajo `sudo -u bastionlx`
Evita escribir la clave en la línea de comandos (quedaría en el historial). Guarda las variables en un fichero de entorno con permisos 600, propiedad de quien lanza el scan:

    install -m 600 /dev/null ~/.bastionlx.env
    $EDITOR ~/.bastionlx.env      # líneas NOMBRE=valor, sin "export" ni comillas

    set -a; . ~/.bastionlx.env; set +a
    sudo --preserve-env=BASTIONLX_SMTP_HOST,BASTIONLX_SMTP_PORT,BASTIONLX_SMTP_USUARIO,BASTIONLX_SMTP_CLAVE,BASTIONLX_MAIL_DE,BASTIONLX_MAIL_PARA,BASTIONLX_SMTP_INSEGURO -u bastionlx bastionlx scan

Esto exige que sudoers permita conservar esas variables (`SETENV` o `env_keep`). No uses `sudo -u bastionlx env NOMBRE=valor ...`: los valores quedarían visibles en `ps`. Para tareas programadas, usa `EnvironmentFile=` (permisos 600) en una unidad systemd.

## Desarrollo
    python -m venv .venv && .venv\Scripts\activate   # en Linux: source .venv/bin/activate
    pip install -e .[dev]
    pytest
