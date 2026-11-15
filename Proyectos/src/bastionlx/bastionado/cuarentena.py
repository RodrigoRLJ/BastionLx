"""Cuarentena de procesos (plan Fase 3, 2.7 y bloque 6). Codigo que ejecuta como root: minimo y revisable.

Contencion REACTIVA (actua despues de scan), no preventiva. Con `[cuarentena] activa = true`, scan crea una
solicitud de tipo proceso POR PID para cada PROC-EXE-TMP o PROC-EXE-BORRADO que no este excluido y lo suspende
con SIGSTOP; el admin decide con liberar (SIGCONT) o terminar (SIGKILL).

Antes de CADA senal se comprueba que el PID sigue siendo el mismo proceso (create_time y exe guardados en la
solicitud); si no, no se envia nada y la solicitud pasa a fallida (defensa contra la reutilizacion de PID).
Todo lo que toca el sistema (psutil, os.kill, reloj) llega por `Sistema` y es inyectable.
"""
import hashlib
import json
import os
import posixpath
import signal
from dataclasses import dataclass
from datetime import datetime
from typing import Callable

import psutil

from bastionlx.bastionado import buzon
from bastionlx.bastionado.buzon import sanear
from bastionlx.bastionado.ejecutor import (
    SALIDA_FALLIDA, Dependencias, Resultado, _actualizar_estado, _auditar, _auditar_antes, _error,
    _notificar, _resultado_texto, hallazgo,
)
from bastionlx.bastionado.roles import Admin
from bastionlx.bastionado.solicitudes import _iso, ahora_utc

REGLA_TMP = "PROC-EXE-TMP"
REGLA_BORRADO = "PROC-EXE-BORRADO"
REGLA_SUSPENDIDO = "PROCESO-SUSPENDIDO"
REGLA_LIBERADO = "PROCESO-LIBERADO"
REGLA_TERMINADO = "PROCESO-TERMINADO"
REGLA_FALLIDO = "PROCESO-CUARENTENA-FALLIDA"
REGLA_TOPE = "PROCESO-CUARENTENA-TOPE"

SOLICITANTE_UID = 0
SOLICITANTE_NOMBRE = "sistema"
RUTAS_SISTEMA = ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/opt", "/snap")  # exe borrado aqui: apt upgrade
TOLERANCIA_CREATE_TIME = 1.0  # segundos
MOTIVO_TOPE = "tope"
MAX_PIDS_ALERTA = 20
SUFIJO_BORRADO = " (deleted)"

ACCIONES = {  # accion -> (senal, regla de auditoria)
    "liberar": (signal.SIGCONT, REGLA_LIBERADO),
    "terminar": (signal.SIGKILL, REGLA_TERMINADO),
}


# --- acceso al sistema (inyectable) --------------------------------------------------------------

def _info_psutil(pid: int) -> dict | None:
    """create_time, exe y estado del proceso; None si no existe. Si no se puede leer, campos a None
    (la comprobacion de identidad falla: no se envia ninguna senal)."""
    try:
        p = psutil.Process(pid)
        return {"create_time": p.create_time(), "exe": p.exe(), "status": p.status()}
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return None
    except psutil.Error:
        return {"create_time": None, "exe": None, "status": None}


def _ppid_psutil(pid: int) -> int | None:
    try:
        return psutil.Process(pid).ppid()
    except psutil.Error:
        return None


@dataclass
class Sistema:
    info: Callable[[int], dict | None] = _info_psutil
    ppid: Callable[[int], int | None] = _ppid_psutil
    enviar: Callable[[int, int], None] = os.kill
    reloj: Callable[[], datetime] = ahora_utc


@dataclass
class Accion:
    ok: bool
    motivo: str
    senal: str | None = None


# --- seleccion -----------------------------------------------------------------------------------

def bajo_ruta_sistema(ruta: str) -> bool:
    ruta = posixpath.normpath(ruta)
    return any(ruta == base or ruta.startswith(base + "/") for base in RUTAS_SISTEMA)


def regla_de(p: dict) -> str | None:
    """PROC-EXE-TMP siempre; PROC-EXE-BORRADO solo si la ruta borrada no esta en un directorio del sistema."""
    if p.get("exe_en_tmp"):
        return REGLA_TMP
    if p.get("exe_borrado") and not bajo_ruta_sistema((p.get("exe") or "").removesuffix(SUFIJO_BORRADO)):
        return REGLA_BORRADO
    return None


def ancestros_de(pid: int, ops: Sistema) -> set[int]:
    """Cadena de procesos padre de `pid` (sin incluirlo): sudo, shell, terminal... No se suspenden nunca."""
    cadena, actual = set(), pid
    while True:
        padre = ops.ppid(actual)
        if not padre or padre in cadena or padre == actual:
            return cadena
        cadena.add(padre)
        actual = padre


def _descendientes(procesos: list[dict], raiz: int) -> set[int]:
    hijos: dict[int, list[int]] = {}
    for p in procesos:
        if p.get("pid") is not None and p.get("ppid") is not None:
            hijos.setdefault(p["ppid"], []).append(p["pid"])
    vistos, pila = set(), [raiz]
    while pila:
        for h in hijos.get(pila.pop(), []):
            if h not in vistos:
                vistos.add(h)
                pila.append(h)
    return vistos


def _exclusion(p: dict, ancestros: set[int], descendientes: set[int], pid_propio: int) -> str | None:
    pid, nombre, exe = p["pid"], p.get("nombre") or "", p.get("exe") or ""
    if pid == 1:
        return "PID 1"
    if pid == 2 or p.get("ppid") == 2 or not exe:
        return "hilo del kernel"
    if pid == pid_propio:
        return "proceso de bastionlx"
    if pid in ancestros:
        return "ancestro de bastionlx"
    if pid in descendientes:
        return "descendiente de bastionlx"
    if nombre.startswith("sshd") or posixpath.basename(exe.removesuffix(SUFIJO_BORRADO)).startswith("sshd"):
        return "sshd"
    return None


def seleccionar(procesos: list[dict], config, ancestros: set[int], pid_propio: int,
                omitir: set[int] = frozenset()) -> tuple[list, list]:
    """(a_suspender, omitidos). a_suspender: [(proceso, regla)] por pid, como mucho `tope_por_scan`.
    omitidos: [(proceso, motivo)]: exclusiones ("excluido: ...", "ruta borrada en directorio del sistema") y
    los que superan el tope (motivo MOTIVO_TOPE). `omitir`: pids ya gestionados (ni se suspenden ni cuentan
    para el tope). Recibe TODOS los procesos (hacen falta para el arbol de descendientes). Funcion pura."""
    descendientes = _descendientes(procesos, pid_propio)
    a_suspender, omitidos = [], []
    for p in sorted((p for p in procesos if p.get("pid") is not None and p["pid"] not in omitir),
                    key=lambda p: p["pid"]):
        regla = regla_de(p)
        if regla is None:
            if p.get("exe_borrado"):
                omitidos.append((p, "ruta borrada en directorio del sistema"))
            continue
        motivo = _exclusion(p, ancestros, descendientes, pid_propio)
        if motivo:
            omitidos.append((p, f"excluido: {motivo}"))
        elif len(a_suspender) >= config.cuarentena_tope_por_scan:
            omitidos.append((p, MOTIVO_TOPE))
        else:
            a_suspender.append((p, regla))
    return a_suspender, omitidos


# --- senales con comprobacion de identidad -------------------------------------------------------

def datos_de(p: dict, regla: str) -> dict:
    """Lo que se guarda de un proceso (columna efecto, clave proceso). El exe va tal cual (se compara luego con
    el de psutil); cmdline saneada y recortada; el resto se sanea al mostrar."""
    return {"pid": p["pid"], "nombre": p.get("nombre"), "exe": p.get("exe"),
            "cmdline": sanear(" ".join(p.get("cmdline") or []), buzon.MAX_CMDLINE),
            "usuario": p.get("usuario"), "create_time": p.get("create_time"), "regla": regla}


def verificar(datos: dict, ops: Sistema) -> tuple[str | None, dict | None]:
    """(motivo, info): motivo None si el PID sigue siendo el mismo proceso (create_time y exe)."""
    info = ops.info(datos["pid"])
    if info is None:
        return "el proceso ya no existe", None
    guardado, actual = datos.get("create_time"), info.get("create_time")
    if guardado is None or actual is None or abs(actual - guardado) > TOLERANCIA_CREATE_TIME:
        return "el PID ya no es el mismo proceso (create_time distinto): posible reutilizacion de PID", info
    if info.get("exe") != datos.get("exe"):
        return "el PID ya no es el mismo proceso (ejecutable distinto): posible reutilizacion de PID", info
    return None, info


def _senal(datos: dict, ops: Sistema, sig: signal.Signals, ya_hecho: Callable[[dict], bool] = lambda info: False) -> Accion:
    motivo, info = verificar(datos, ops)
    if motivo:
        return Accion(False, motivo)
    if ya_hecho(info):
        return Accion(True, "ya estaba en ese estado: no se envia senal")
    try:
        ops.enviar(datos["pid"], sig)
    except ProcessLookupError:
        return Accion(False, "el proceso termino antes de enviar la senal", sig.name)
    except OSError as e:
        return Accion(False, f"no se pudo enviar {sig.name}: {e.strerror or e}", sig.name)
    return Accion(True, "senal enviada", sig.name)


def suspender(datos: dict, ops: Sistema) -> Accion:
    """SIGSTOP tras comprobar la identidad; un proceso ya parado no recibe otra senal."""
    return _senal(datos, ops, signal.SIGSTOP, lambda info: info.get("status") == psutil.STATUS_STOPPED)


def liberar(datos: dict, ops: Sistema) -> Accion:
    return _senal(datos, ops, signal.SIGCONT)


def terminar(datos: dict, ops: Sistema) -> Accion:
    return _senal(datos, ops, signal.SIGKILL)


# --- scan: crear la solicitud y suspender --------------------------------------------------------

def _datos(s: dict) -> dict:
    return (s.get("efecto") or {}).get("proceso") or {}


def hash_solicitud(s: dict) -> str:
    """sha256 del id y del detalle guardado: lo que enlaza la entrada del log con la solicitud."""
    return hashlib.sha256(json.dumps({"id": s["id"], "proceso": _datos(s)}, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def _mismo(datos: dict, p: dict) -> bool:
    ct, otro = datos.get("create_time"), p.get("create_time")
    return (datos.get("pid") == p.get("pid") and ct is not None and otro is not None
            and abs(ct - otro) <= TOLERANCIA_CREATE_TIME)


def ya_gestionados(dep: Dependencias, ops: Sistema, procesos: list[dict]) -> tuple[set[int], dict]:
    """Idempotencia. Devuelve ({pids que no hay que tocar}, {pid: solicitud pendiente a reintentar}).
    No se toca un proceso que ya tiene solicitud (mismo pid y create_time) en cualquier estado ni uno que ya
    esta parado; la excepcion es una solicitud pendiente cuyo proceso sigue sin estar parado (la suspension no
    llego a hacerse, p. ej. por un fallo de auditoria): se reintenta con la misma solicitud."""
    existentes = [s for s in dep.sol.listar() if s["tipo"] == "proceso"]
    omitir, reintentos = set(), {}
    for p in procesos:
        if regla_de(p) is None or p.get("pid") is None:
            continue
        previa = next((s for s in existentes if _mismo(_datos(s), p)), None)
        info = ops.info(p["pid"])
        parado = bool(info) and info.get("status") == psutil.STATUS_STOPPED
        if previa is not None and previa["estado"] == "pendiente" and info is not None and not parado:
            reintentos[p["pid"]] = previa
        elif previa is not None or parado:
            omitir.add(p["pid"])
    return omitir, reintentos


def contener(dep: Dependencias, ops: Sistema, p: dict, regla: str, previa: dict | None = None) -> str:
    """Solicitud por PID, auditoria fail-closed y SIGSTOP. Devuelve "suspendido", "fallido" o "sin-auditar"."""
    s = previa
    if s is None:
        s = dep.sol.obtener(dep.sol.crear("proceso", SOLICITANTE_UID, SOLICITANTE_NOMBRE, "sospechoso",
                                          efecto={"proceso": datos_de(p, regla)}))
    datos, huella = _datos(s), hash_solicitud(s)
    texto = f"suspendiendo proceso por {regla}: {buzon.texto_proceso(s, con_cmdline=True)}; hash_solicitud={huella}"
    h = hallazgo(REGLA_SUSPENDIDO, "sospechoso", s, "suspendido", texto)
    h["hash_solicitud"] = huella
    fallo = _auditar_antes(dep, [h])
    if fallo:  # fail-closed: sin auditoria no se suspende; la solicitud sigue pendiente y scan lo reintenta
        dep.avisos.append(f"{fallo}; el proceso {sanear(datos.get('pid'), 12)} de #{s['id']} no se suspende")
        return "sin-auditar"
    accion = suspender(datos, ops)
    if accion.ok:
        _notificar(dep, [h])
        return "suspendido"
    dep.sol.pasar_a_ejecutando(s["id"], por=SOLICITANTE_NOMBRE)
    _fallar(dep, s, datos, accion, "suspender", SOLICITANTE_NOMBRE)
    return "fallido"


def _fallar(dep: Dependencias, s: dict, datos: dict, accion: Accion, que: str, quien: str) -> None:
    """ejecutando -> fallida (con el motivo), auditoria y notificacion, estado publico."""
    resultado = _resultado_texto(accion=que, pid=datos.get("pid"), senal=accion.senal, error=sanear(accion.motivo, 200))
    dep.sol.transicionar(s["id"], "ejecutando", "fallida", resultado=resultado)
    _auditar(dep, [hallazgo(REGLA_FALLIDO, "sospechoso", s, "fallida",
                            f"{que} por {quien} sin senal efectiva: {sanear(accion.motivo, 200)};"
                            f" {buzon.texto_proceso(s)}")])
    _actualizar_estado(dep, s["solicitante_uid"])


def alertar_tope(dep: Dependencias, ops: Sistema, omitidos: list[dict], tope: int) -> None:
    """Una sola alerta por scan, solo con la cuenta y los pids (ningun texto del proceso)."""
    if not omitidos:
        return
    pids = [p["pid"] for p in omitidos]
    lista = ", ".join(str(i) for i in pids[:MAX_PIDS_ALERTA]) + (", ..." if len(pids) > MAX_PIDS_ALERTA else "")
    marca = _iso(ops.reloj())
    _auditar(dep, [{"severidad": "sospechoso", "regla": REGLA_TOPE, "huella": f"{REGLA_TOPE}:{marca}",
                    "detalle": f"{len(pids)} proceso(s) sospechoso(s) no se suspenden: tope de {tope} por scan"
                               f" alcanzado (pids: {lista})"}])


def contener_scan(dep: Dependencias, ops: Sistema, procesos: list[dict], config, pid_propio: int) -> dict:
    """Parte de scan con la cuarentena activa. Devuelve el recuento por resultado (para mensajes y tests)."""
    omitir, reintentos = ya_gestionados(dep, ops, procesos)
    a_suspender, omitidos = seleccionar(procesos, config, ancestros_de(pid_propio, ops), pid_propio, omitir)
    cuenta = {"suspendido": 0, "fallido": 0, "sin-auditar": 0, "tope": 0}
    for p, regla in a_suspender:
        cuenta[contener(dep, ops, p, regla, reintentos.get(p["pid"]))] += 1
    por_tope = [p for p, motivo in omitidos if motivo == MOTIVO_TOPE]
    cuenta["tope"] = len(por_tope)
    alertar_tope(dep, ops, por_tope, config.cuarentena_tope_por_scan)
    return cuenta


# --- decisiones del admin: liberar y terminar ----------------------------------------------------

def decidir(dep: Dependencias, ops: Sistema, id_: int, admin: Admin, accion: str) -> Resultado:
    """liberar (SIGCONT) o terminar (SIGKILL) una solicitud de tipo proceso pendiente. Codigo 0 ejecutada,
    7 fallida (p. ej. el PID ya no coincide), 1 si no se hizo nada. Audita ANTES de actuar (fail-closed)."""
    if not isinstance(admin, Admin):
        return _error(f"solo un admin puede {accion}")
    s = dep.sol.obtener(id_)
    if s is None:
        return _error(f"no existe la solicitud #{id_}")
    if s["tipo"] != "proceso":
        return _error(f"la solicitud #{id_} es una operacion, no un proceso en cuarentena: usa aprobar o rechazar")
    if s["estado"] != "pendiente":
        return _error(f"la solicitud #{id_} esta en estado '{s['estado']}', no 'pendiente'")
    datos = _datos(s)
    if not isinstance(datos.get("pid"), int):
        return _error(f"la solicitud #{id_} no tiene datos de proceso validos")
    sig, regla = ACCIONES[accion]
    previo = hallazgo(regla, "sospechoso", s, "ejecutando",
                      f"{accion} decidido por {admin.nombre} ({sig.name}): {buzon.texto_proceso(s)}")
    fallo = _auditar_antes(dep, [previo])
    if fallo:
        return _error(f"{fallo}; no se envia ninguna senal y #{id_} sigue pendiente")
    if not dep.sol.pasar_a_ejecutando(id_, por=admin.nombre):
        return _error(f"la solicitud #{id_} ya no esta pendiente")
    resultado = (liberar if accion == "liberar" else terminar)(datos, ops)
    if not resultado.ok:
        _fallar(dep, s, datos, resultado, accion, admin.nombre)
        return Resultado(SALIDA_FALLIDA, f"Solicitud #{id_}: fallida: {sanear(resultado.motivo, 200)}", "fallida")
    texto = _resultado_texto(accion=accion, pid=datos["pid"], senal=sig.name)
    dep.sol.transicionar(id_, "ejecutando", "ejecutada", resultado=texto)
    _auditar(dep, [hallazgo(regla, "normal", s, "ejecutada",
                            f"{accion} ejecutado por {admin.nombre} ({sig.name}): {buzon.texto_proceso(s)}")])
    _actualizar_estado(dep, s["solicitante_uid"])
    return Resultado(0, f"Solicitud #{id_}: ejecutada. {texto}", "ejecutada")
