"""Quien es admin de bastionlx (plan Fase 3, 1 y 2.1). Codigo que decide privilegios: minimo y revisable.

Condiciones, TODAS necesarias:
  1. euid == 0 y uid real == 0 (lanzado con sudo; SUDO_UID solo cuenta si el uid real es root).
  2. SUDO_UID presente, decimal, distinto de 0 y con cuenta en passwd. Una sesion root directa (su -,
     login como root) no lo tiene y se niega; `sudo -i` si lo tiene y vale. Si hay SUDO_USER debe coincidir.
  3. El usuario real (el de SUDO_UID) pertenece al grupo `grupo_admin`, comprobado con
     os.getgrouplist(nombre, gid_primario) (incluye el grupo primario; gr_mem no). Sin grupo_admin, o si
     el grupo no existe, se niega todo.

Limite aceptado y documentado: SUDO_UID lo puede falsificar quien ya tiene `sudo ALL` (que ya es root).
"""
import grp
import os
import pwd
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Callable


class NoAutorizado(Exception):
    """Quien lanza no es admin; el mensaje es apto para el usuario."""


@dataclass(frozen=True)
class Admin:
    """Identidad del admin que decide (se registra como decidida_por)."""
    uid: int
    nombre: str


@dataclass(frozen=True)
class EntornoRoles:
    """Fuentes inyectables: getpwuid(uid) y getgrnam(nombre) lanzan KeyError si no existen."""
    getuid: Callable[[], int]
    geteuid: Callable[[], int]
    environ: Mapping[str, str]
    getpwuid: Callable
    getgrnam: Callable
    getgrouplist: Callable[[str, int], list[int]]


def entorno_real() -> EntornoRoles:
    return EntornoRoles(os.getuid, os.geteuid, os.environ, pwd.getpwuid, grp.getgrnam, os.getgrouplist)


def comprobar_admin(grupo_admin: str | None, env: EntornoRoles) -> Admin:
    """Devuelve el Admin o lanza NoAutorizado con el motivo."""
    if env.geteuid() != 0 or env.getuid() != 0:
        raise NoAutorizado("hace falta ejecutarlo como root con sudo")
    sudo_uid = env.environ.get("SUDO_UID", "")
    if not sudo_uid:
        raise NoAutorizado("sesion root directa (sin SUDO_UID): usa 'sudo bastionlx ...' desde tu cuenta")
    if not (sudo_uid.isascii() and sudo_uid.isdigit()) or int(sudo_uid) == 0:
        raise NoAutorizado("SUDO_UID no valido")
    uid = int(sudo_uid)
    try:
        p = env.getpwuid(uid)
    except KeyError:
        raise NoAutorizado(f"el uid {uid} no tiene cuenta en passwd") from None
    sudo_user = env.environ.get("SUDO_USER")
    if sudo_user is not None and sudo_user != p.pw_name:
        raise NoAutorizado("SUDO_USER no coincide con SUDO_UID")
    if not grupo_admin:
        raise NoAutorizado("grupo_admin no esta configurado")
    try:
        gid = env.getgrnam(grupo_admin).gr_gid
    except KeyError:
        raise NoAutorizado(f"el grupo de admins '{grupo_admin}' no existe") from None
    if gid not in env.getgrouplist(p.pw_name, p.pw_gid):
        raise NoAutorizado(f"el usuario {p.pw_name} no pertenece al grupo '{grupo_admin}'")
    return Admin(uid, p.pw_name)


def descripcion_llamante(env: EntornoRoles) -> dict:
    """Quien intento algo (para registrar intentos no autorizados). Mejor esfuerzo, sin lanzar."""
    uid = env.getuid()
    try:
        nombre = env.getpwuid(uid).pw_name
    except Exception:
        nombre = "?"
    return {"uid": uid, "nombre": nombre, "euid": env.geteuid(),
            "sudo_uid": env.environ.get("SUDO_UID"), "sudo_user": env.environ.get("SUDO_USER")}


def entorno_falso(uid=0, euid=0, environ=None, usuarios=(), grupos=()) -> EntornoRoles:
    """Entorno en memoria para tests. usuarios: (nombre, uid, gid); grupos: (nombre, gid, [miembros]).
    getgrouplist simula al real: gid primario mas los grupos en cuyos miembros figura el usuario."""
    por_uid = {u: pwd.struct_passwd((n, "x", u, g, "", f"/home/{n}", "/bin/bash")) for n, u, g in usuarios}
    por_nombre = {n: grp.struct_group((n, "x", g, list(m))) for n, g, m in grupos}

    def getpwuid(u):
        return por_uid[u]

    def getgrnam(n):
        return por_nombre[n]

    def getgrouplist(nombre, gid):
        return [gid] + [g.gr_gid for g in por_nombre.values() if nombre in g.gr_mem and g.gr_gid != gid]

    return EntornoRoles(lambda: uid, lambda: euid, dict(environ or {}), getpwuid, getgrnam, getgrouplist)
