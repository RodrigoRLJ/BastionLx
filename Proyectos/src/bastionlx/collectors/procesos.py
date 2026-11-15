"""Collector de procesos (solo lectura)."""
from typing import Callable, Iterable

import psutil

DIRS_SOSPECHOSOS = ("/tmp/", "/dev/shm/", "/var/tmp/")
_ATRIBUTOS = ["pid", "ppid", "name", "username", "exe", "cmdline", "create_time"]


def _fuente_psutil() -> Iterable[dict]:
    """Devuelve dicts con pid, ppid, name, username, exe, cmdline, create_time por proceso."""
    for p in psutil.process_iter():
        try:
            yield p.as_dict(attrs=_ATRIBUTOS, ad_value=None)
        except psutil.NoSuchProcess:
            continue


def _marcas(exe: str | None) -> tuple[bool, bool]:
    if not exe:
        return False, False
    borrado = exe.endswith(" (deleted)")
    ruta = exe.removesuffix(" (deleted)")
    return ruta.startswith(DIRS_SOSPECHOSOS), borrado


def recolectar(fuente: Callable[[], Iterable[dict]] = _fuente_psutil) -> dict:
    errores: list[str] = []
    procesos = []
    try:
        for p in fuente():
            exe = p.get("exe") or None
            en_tmp, borrado = _marcas(exe)
            procesos.append({
                "pid": p.get("pid"),
                "ppid": p.get("ppid"),
                "nombre": p.get("name"),
                "usuario": p.get("username"),
                "exe": exe,
                "cmdline": list(p.get("cmdline") or []),
                "exe_en_tmp": en_tmp,
                "exe_borrado": borrado,
                "create_time": p.get("create_time"),  # solo para la cuarentena: no entra en los hallazgos
            })
    except Exception as e:  # la fuente no debe romper el collector
        errores.append(f"procesos: {e}")
    procesos.sort(key=lambda p: (p["pid"] is None, p["pid"] or 0))
    return {"procesos": procesos, "errores": errores}
