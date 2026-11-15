"""Collector de usuarios y grupos (solo lectura)."""
import os
import stat
from pathlib import Path

PASSWD = "/etc/passwd"
GROUP = "/etc/group"
SHADOW = "/etc/shadow"


def _leer_lineas(ruta: str, errores: list[str]) -> list[str]:
    try:
        texto = Path(ruta).read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        errores.append(f"{ruta}: {e.strerror or e}")
        return []
    return [l for l in texto.splitlines() if l.strip() and not l.startswith("#")]


def _entero(valor: str) -> int | None:
    try:
        return int(valor)
    except ValueError:
        return None


def _usuarios(ruta: str, errores: list[str]) -> list[dict]:
    resultado = []
    for linea in _leer_lineas(ruta, errores):
        c = linea.split(":")
        if len(c) != 7:
            errores.append(f"{ruta}: linea mal formada ignorada")
            continue
        # c[1] (campo de contrasena) se descarta a proposito
        resultado.append({
            "nombre": c[0],
            "uid": _entero(c[2]),
            "gid": _entero(c[3]),
            "gecos": c[4],
            "home": c[5],
            "shell": c[6],
        })
    return sorted(resultado, key=lambda u: (u["uid"] is None, u["uid"] or 0, u["nombre"]))


def _grupos(ruta: str, errores: list[str]) -> list[dict]:
    resultado = []
    for linea in _leer_lineas(ruta, errores):
        c = linea.split(":")
        if len(c) != 4:
            errores.append(f"{ruta}: linea mal formada ignorada")
            continue
        resultado.append({
            "nombre": c[0],
            "gid": _entero(c[2]),
            "miembros": sorted(m for m in c[3].split(",") if m),
        })
    return sorted(resultado, key=lambda g: (g["gid"] is None, g["gid"] or 0, g["nombre"]))


def _meta_shadow(ruta: str, errores: list[str]) -> dict:
    """Solo metadatos: nunca se abre ni se lee el contenido del fichero."""
    try:
        st = os.stat(ruta)
    except OSError as e:
        errores.append(f"{ruta}: {e.strerror or e}")
        return {"existe": False}
    return {
        "existe": True,
        "permisos": format(stat.S_IMODE(st.st_mode), "04o"),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mtime": int(st.st_mtime),
    }


def recolectar(
    ruta_passwd: str = PASSWD,
    ruta_group: str = GROUP,
    ruta_shadow: str = SHADOW,
) -> dict:
    errores: list[str] = []
    return {
        "usuarios": _usuarios(ruta_passwd, errores),
        "grupos": _grupos(ruta_group, errores),
        "shadow": _meta_shadow(ruta_shadow, errores),
        "errores": errores,
    }
