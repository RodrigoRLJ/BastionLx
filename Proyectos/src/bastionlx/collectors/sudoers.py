"""Collector de sudoers (solo lectura)."""
import re
from pathlib import Path

SUDOERS = "/etc/sudoers"
SUDOERS_D = "/etc/sudoers.d"

_NOPASSWD = re.compile(r"\bNOPASSWD\s*:")
_ALL = re.compile(r"\bALL\b")
_DIRECTIVAS = ("Defaults", "User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias")


def _logicas(texto: str) -> list[str]:
    """Une las líneas continuadas con '\\' y descarta vacías y comentarios."""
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
