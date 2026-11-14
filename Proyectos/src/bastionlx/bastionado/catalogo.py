"""Catálogo (lista blanca) y validador de argv de operaciones sensibles (plan Fase 3, 2.5).

`validar(argv, entorno)` recibe el argv completo (primer elemento: ruta absoluta del binario) y
devuelve un dict serializable o lanza ErrorCatalogo. No ejecuta nada ni toca el sistema salvo
lectura a través del Entorno inyectado.
"""
import grp
import posixpath
import pwd
import re
from dataclasses import dataclass
from typing import Callable, Collection, Optional

from bastionlx.rules import motor

RE_NOMBRE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
RE_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
UID_MIN_POR_DEFECTO = 1000
UID_NOBODY = 65534
MAX_COMENTARIO = 256

USERADD, USERMOD = "/usr/sbin/useradd", "/usr/sbin/usermod"
GPASSWD, USERDEL, PASSWD = "/usr/bin/gpasswd", "/usr/sbin/userdel", "/usr/bin/passwd"

# Opciones que se rechazan siempre, con mensaje propio (el resto de "-x" se rechaza como desconocida).
_PROHIBIDAS = {
    "-o": "-o (UID duplicado)",
    "--non-unique": "--non-unique (UID duplicado)",
    "-u": "-u (cambio de UID)",
    "--uid": "--uid (cambio de UID)",
    "-R": "-R/--root", "--root": "-R/--root",
    "--prefix": "--prefix",
}


class ErrorCatalogo(ValueError):
    """Operación fuera del catálogo o con argumentos no válidos; el mensaje es apto para el usuario."""


@dataclass(frozen=True)
class Entorno:
    """Fuentes de datos del sistema, inyectables.

    usuario(nombre) -> {"nombre","uid","gid","home","shell"} o None
    grupo(nombre)   -> {"nombre","gid","miembros"} o None
    shells()        -> shells válidas (contenido de /etc/shells)
    uid_min()       -> UID_MIN de /etc/login.defs
    miembros_admin() -> nombres de las cuentas del grupo de admins (también por grupo primario)
    """
    usuario: Callable[[str], Optional[dict]]
    grupo: Callable[[str], Optional[dict]]
    shells: Callable[[], Collection[str]]
    uid_min: Callable[[], int]
    miembros_admin: Callable[[], Collection[str]]
    grupo_admin: str = motor.GRUPO_ADMIN_POR_DEFECTO


def entorno_real(grupo_admin: str = motor.GRUPO_ADMIN_POR_DEFECTO, ruta_shells: str = "/etc/shells",
                 ruta_login_defs: str = "/etc/login.defs") -> Entorno:
    """Implementación sobre pwd/grp y ficheros del sistema (solo lectura)."""
    def usuario(nombre):
        try:
            p = pwd.getpwnam(nombre)
        except (KeyError, ValueError):
            return None
        return {"nombre": p.pw_name, "uid": p.pw_uid, "gid": p.pw_gid, "home": p.pw_dir, "shell": p.pw_shell}

    def grupo(nombre):
        try:
            g = grp.getgrnam(nombre)
        except (KeyError, ValueError):
            return None
        return {"nombre": g.gr_name, "gid": g.gr_gid, "miembros": list(g.gr_mem)}

    def shells():
        try:
            with open(ruta_shells, encoding="utf-8", errors="replace") as f:
                lineas = [ln.strip() for ln in f]
        except OSError:
            return set()
        return {ln for ln in lineas if ln.startswith("/")}

    def uid_min():
        try:
            with open(ruta_login_defs, encoding="utf-8", errors="replace") as f:
                for ln in f:
                    m = re.match(r"\s*UID_MIN\s+(\d+)\s*(#.*)?$", ln)
                    if m:
                        return int(m.group(1))
        except OSError:
            pass
        return UID_MIN_POR_DEFECTO

    def miembros_admin():
        g = grupo(grupo_admin)
        if g is None:
            return set()
        primarios = {p.pw_name for p in pwd.getpwall() if p.pw_gid == g["gid"]}
        return set(g["miembros"]) | primarios

    return Entorno(usuario, grupo, shells, uid_min, miembros_admin, grupo_admin)


def entorno_falso(usuarios=(), grupos=(), shells=("/bin/bash", "/bin/sh"), uid_min=UID_MIN_POR_DEFECTO,
                  grupo_admin=motor.GRUPO_ADMIN_POR_DEFECTO) -> Entorno:
    """Entorno en memoria para tests. usuarios/grupos: listas de dicts como los de Entorno."""
    us = {u["nombre"]: dict(u) for u in usuarios}
    gs = {g["nombre"]: dict(g) for g in grupos}

    def miembros_admin():
        g = gs.get(grupo_admin)
        if g is None:
            return set()
        return set(g.get("miembros", [])) | {u["nombre"] for u in us.values() if u["gid"] == g["gid"]}

    return Entorno(us.get, gs.get, lambda: set(shells), lambda: uid_min, miembros_admin, grupo_admin)


# --- utilidades de validación -------------------------------------------------------------------

def _nombre(valor: str, que: str) -> str:
    if not RE_NOMBRE.match(valor):
        raise ErrorCatalogo(f"{que} no válido: {valor!r} (debe cumplir ^[a-z_][a-z0-9_-]{{0,31}}$)")
    return valor


def _valor_opcion(args: list, i: int, opcion: str) -> str:
    if i + 1 >= len(args):
        raise ErrorCatalogo(f"la opción {opcion} necesita un valor")
    valor = args[i + 1]
    if valor.startswith("-"):
        raise ErrorCatalogo(f"valor no permitido para {opcion}: {valor!r} (empieza por '-')")
    return valor


def _grupo_valido(nombre: str, env: Entorno) -> dict:
    _nombre(nombre, "nombre de grupo")
    if nombre == env.grupo_admin:
        raise ErrorCatalogo(f"el grupo de admins '{nombre}' no puede usarse en solicitudes")
    g = env.grupo(nombre)
    if g is None:
        raise ErrorCatalogo(f"el grupo '{nombre}' no existe")
    if g["gid"] == 0:
        raise ErrorCatalogo(f"el grupo '{nombre}' tiene GID 0: no permitido")
    return g


def _lista_grupos(valor: str, env: Entorno) -> list:
    nombres = valor.split(",")
    if len(set(nombres)) != len(nombres):
        raise ErrorCatalogo("grupos repetidos en la lista")
    for n in nombres:
        _grupo_valido(n, env)
    return nombres


def _objetivo_existente(nombre: str, env: Entorno) -> str:
    """Cuenta humana existente: UID >= UID_MIN (sin nobody), home bajo /home y no es admin."""
    _nombre(nombre, "nombre de usuario")
    if nombre == "root":
        raise ErrorCatalogo("no se permiten operaciones sobre 'root'")
    if nombre == env.grupo_admin or nombre in env.miembros_admin():
        raise ErrorCatalogo(f"'{nombre}' es una cuenta de admin de bastionlx: no se permiten operaciones sobre ella")
    u = env.usuario(nombre)
    if u is None:
        raise ErrorCatalogo(f"el usuario '{nombre}' no existe")
    if u["uid"] == 0:
        raise ErrorCatalogo(f"'{nombre}' tiene UID 0: no permitido")
    if u["uid"] < env.uid_min() or u["uid"] == UID_NOBODY:
        raise ErrorCatalogo(f"'{nombre}' (UID {u['uid']}) no es una cuenta humana (UID_MIN={env.uid_min()})")
    home = u["home"] or ""
    if not home.startswith("/home/") or posixpath.normpath(home) != home:
        raise ErrorCatalogo(f"el home de '{nombre}' ({home!r}) no está bajo /home")
    return nombre


def _separar_nombre(args: list) -> tuple:
    """Devuelve (opciones, nombre): el último argumento es el posicional, con '--' opcional delante."""
    if not args:
        raise ErrorCatalogo("falta el nombre de usuario")
    nombre = args[-1]
    opciones = args[:-1]
    if opciones and opciones[-1] == "--":
        opciones = opciones[:-1]
    if "--" in opciones:
        raise ErrorCatalogo("'--' solo puede ir justo antes del nombre")
    if nombre.startswith("-"):
        raise ErrorCatalogo(f"argumento no permitido: {nombre!r} (empieza por '-')")
    return opciones, nombre


def _desconocida(arg: str) -> ErrorCatalogo:
    if arg in _PROHIBIDAS:
        return ErrorCatalogo(f"opción prohibida: {_PROHIBIDAS[arg]}")
    if arg.startswith("-"):
        return ErrorCatalogo(f"opción no permitida: {arg!r}")
    return ErrorCatalogo(f"argumento inesperado: {arg!r}")


def _severidad(grupos: list, env: Entorno) -> str:
    return motor.CRITICO if any(motor.es_privilegiado(g, env.grupo_admin) for g in grupos) else motor.SOSPECHOSO


def _resultado(operacion, argv_norm, objetivo, grupos, env) -> dict:
    return {
        "operacion": operacion,
        "argv_normalizado": argv_norm,
        "objetivo": objetivo,
        "grupos": grupos,
        "severidad": _severidad(grupos, env),
    }


# --- operaciones --------------------------------------------------------------------------------

def _alta_usuario(args, env):
    opciones, nombre = _separar_nombre(args)
    vistas, i = {}, 0
    while i < len(opciones):
        o = opciones[i]
        if o == "-m":
            vistas["-m"], i = True, i + 1
            continue
        if o in ("-s", "-G", "-c"):
            if o in vistas:
                raise ErrorCatalogo(f"opción repetida: {o}")
            vistas[o] = _valor_opcion(opciones, i, o)
            i += 2
            continue
        raise _desconocida(o)
    _nombre(nombre, "nombre de usuario")
    if nombre == "root" or nombre == env.grupo_admin:
        raise ErrorCatalogo(f"no se permite crear la cuenta '{nombre}'")
    if env.usuario(nombre) is not None or env.grupo(nombre) is not None:
        raise ErrorCatalogo(f"'{nombre}' ya existe como usuario o grupo")
    grupos = []
    norm = [USERADD]
    if vistas.get("-m"):
        norm.append("-m")
    if "-s" in vistas:
        if vistas["-s"] not in env.shells():
            raise ErrorCatalogo(f"shell no válida (no está en /etc/shells): {vistas['-s']!r}")
        norm += ["-s", vistas["-s"]]
    if "-G" in vistas:
        grupos = _lista_grupos(vistas["-G"], env)
        norm += ["-G", ",".join(grupos)]
    if "-c" in vistas:
        c = vistas["-c"]
        if ":" in c or "\n" in c or "\r" in c:
            raise ErrorCatalogo("el comentario (-c) no puede contener ':' ni saltos de línea")
        if not c or len(c) > MAX_COMENTARIO:
            raise ErrorCatalogo(f"el comentario (-c) debe tener entre 1 y {MAX_COMENTARIO} caracteres")
        norm += ["-c", c]
    norm += ["--", nombre]
    return _resultado("alta_usuario", norm, nombre, grupos, env)


def _cambio_grupos(args, env):
    opciones, nombre = _separar_nombre(args)
    if len(opciones) == 0:
        raise ErrorCatalogo("usermod: falta la acción (-aG, -G, -g, -L o -U)")
    accion = opciones[0]
    if accion in ("-L", "-U"):
        if len(opciones) != 1:
            raise ErrorCatalogo(f"usermod {accion} no admite más opciones")
        norm, grupos = [USERMOD, accion], []
    elif accion in ("-aG", "-G", "-g"):
        if len(opciones) != 2:
            raise ErrorCatalogo(f"usermod {accion} necesita exactamente un valor y ninguna otra opción")
        valor = _valor_opcion(opciones, 0, accion)
        if accion == "-g":
            grupos = [_grupo_valido(valor, env)["nombre"]]
        else:
            grupos = _lista_grupos(valor, env)
        norm = [USERMOD, accion, ",".join(grupos)]
    else:
        raise _desconocida(accion)
    _objetivo_existente(nombre, env)
    return _resultado("cambio_grupos", norm + ["--", nombre], nombre, grupos, env)


def _grupo_miembro(args, env):
    if len(args) == 4 and args[2] == "--":  # forma con '--' tolerada, se normaliza
        args = args[:2] + args[3:]
    if len(args) != 3:
        raise ErrorCatalogo("gpasswd: se espera -a|-d <usuario> <grupo>")
    opcion, usuario, grupo = args
    if opcion not in ("-a", "-d"):
        raise _desconocida(opcion)
    for v in (usuario, grupo):
        if v.startswith("-"):
            raise ErrorCatalogo(f"argumento no permitido: {v!r} (empieza por '-')")
    _objetivo_existente(usuario, env)
    g = _grupo_valido(grupo, env)
    return _resultado("grupo_miembro", [GPASSWD, opcion, usuario, g["nombre"]], usuario, [g["nombre"]], env)


def _baja_usuario(args, env):
    opciones, nombre = _separar_nombre(args)
    for o in opciones:
        if o != "-r":
            raise _desconocida(o)
    if len(opciones) > 1:
        raise ErrorCatalogo("opción repetida: -r")
    _objetivo_existente(nombre, env)
    return _resultado("baja_usuario", [USERDEL] + opciones + ["--", nombre], nombre, [], env)


def _bloqueo_cuenta(args, env):
    opciones, nombre = _separar_nombre(args)
    if len(opciones) != 1 or opciones[0] not in ("-l", "-u"):
        if opciones and opciones[0] not in ("-l", "-u"):
            raise _desconocida(opciones[0])
        raise ErrorCatalogo("passwd: solo se permite exactamente -l o -u")
    _objetivo_existente(nombre, env)
    return _resultado("bloqueo_cuenta", [PASSWD, opciones[0], "--", nombre], nombre, [], env)


_BINARIOS = {
    USERADD: _alta_usuario,
    USERMOD: _cambio_grupos,
    GPASSWD: _grupo_miembro,
    USERDEL: _baja_usuario,
    PASSWD: _bloqueo_cuenta,
}


def validar(argv, entorno: Entorno) -> dict:
    """Valida un argv completo contra el catálogo y devuelve un dict serializable:
    operacion, argv_normalizado, objetivo, grupos, severidad. Lanza ErrorCatalogo si no cumple."""
    if not isinstance(argv, (list, tuple)) or not argv or not all(isinstance(a, str) for a in argv):
        raise ErrorCatalogo("argv debe ser una lista no vacía de cadenas")
    for a in argv:
        if RE_CONTROL.search(a):
            raise ErrorCatalogo(f"carácter de control en un argumento: {a!r}")
    manejador = _BINARIOS.get(argv[0])
    if manejador is None:
        raise ErrorCatalogo(f"binario fuera del catálogo: {argv[0]!r}")
    return manejador(list(argv[1:]), entorno)
