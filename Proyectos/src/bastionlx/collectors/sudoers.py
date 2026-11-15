"""Collector de sudoers (solo lectura)."""
import re
from pathlib import Path

SUDOERS = "/etc/sudoers"
SUDOERS_D = "/etc/sudoers.d"

_NOPASSWD = re.compile(r"\bNOPASSWD\s*:")
_ALL = re.compile(r"\bALL\b")
_DIRECTIVAS = ("Defaults", "User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias")


def _logicas(texto: str) -> list[str]:
    """Une las lineas continuadas con '\\' y descarta vacias y comentarios."""
    resultado, acum = [], ""
    for linea in texto.splitlines():
        if linea.endswith("\\"):
            acum += linea[:-1]
            continue
        completa = (acum + linea).strip()
        acum = ""
        if completa and not completa.startswith("#"):
            resultado.append(completa)
    if acum.strip() and not acum.strip().startswith("#"):
        resultado.append(acum.strip())
    return resultado


def _leer_reglas(ruta: str, errores: list[str]) -> list[dict]:
    try:
        texto = Path(ruta).read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        errores.append(f"{ruta}: {e.strerror or e}")
        return []
    reglas = []
    for linea in _logicas(texto):
        # '#include' y '#includedir' ya quedan fuera como comentarios
        reglas.append({
            "fichero": ruta,
            "regla": linea,
            "directiva": linea.startswith(_DIRECTIVAS),
            "nopasswd": bool(_NOPASSWD.search(linea)),
            "all": bool(_ALL.search(linea)),
        })
    return reglas


def _ficheros_d(ruta_d: str, errores: list[str]) -> list[str]:
    try:
        return sorted(str(p) for p in Path(ruta_d).iterdir() if p.is_file())
    except OSError as e:
        errores.append(f"{ruta_d}: {e.strerror or e}")
        return []


def recolectar(ruta_sudoers: str = SUDOERS, ruta_dir: str = SUDOERS_D) -> dict:
    errores: list[str] = []
    reglas = _leer_reglas(ruta_sudoers, errores)
    for fichero in _ficheros_d(ruta_dir, errores):
        reglas += _leer_reglas(fichero, errores)
    return {"reglas": reglas, "errores": errores}


# %grupo, %:grupo (grupo no Unix) y %#gid; el nombre se valida despues como cualquier otro
_GRUPO_CITADO = re.compile(r"%:?(#\d+|[A-Za-z0-9_][A-Za-z0-9_.-]*)")


def grupos_citados(reglas: list[dict]) -> set[str]:
    """Grupos citados como %grupo en la parte de usuarios de las reglas y en los User_Alias.
    Los %#gid se devuelven como '#gid'. Las demas directivas (Defaults, Runas_Alias...) no dan privilegios."""
    citados = set()
    for r in reglas:
        texto = r["regla"]
        if texto.startswith("User_Alias"):
            parte = texto.partition("=")[2]
        elif r["directiva"]:
            continue
        else:
            parte = texto.partition("=")[0]  # lista de usuarios y de hosts, antes del primer '='
        citados.update(_GRUPO_CITADO.findall(parte))
    return citados
