"""Rutas fijas del sistema (plan Fase 3, 2.1). No son opciones del CLI ni variables de entorno;
los tests las sustituyen con monkeypatch. Siempre se leen como `rutas.X` en el momento de uso."""

BUZON = "/var/spool/bastionlx/pendientes"
TRABAJO = "/var/spool/bastionlx/trabajo"
CUARENTENA = "/var/spool/bastionlx/cuarentena"  # root 0700, la crea el despliegue (mismo sistema de ficheros)
ESTADO = "/var/spool/bastionlx/estado"
DB = "/var/lib/bastionlx/bastionlx.db"
CONFIG = "/etc/bastionlx/config.toml"
LOG = "/var/lib/bastionlx/auditoria.log"
AUTH = "/etc/bastionlx/auth"  # credenciales de los admins: root 0700, ficheros USUARIO.cred 0600
