"""Decisiones del admin sobre solicitudes (plan Fase 3, 2.4 y 2.6): aprobar y ejecutar, rechazar, resolver
y revisar. Codigo que ejecuta como root: minimo y revisable.

aprobar: admin -> pendiente -> hash y catalogo -> Aprobador -> AUDITAR (fail-closed) -> pasar_a_ejecutando
(atomico, exige caduca > ahora) -> subprocess sin shell y con entorno limpio -> ejecutada | fallida | incierta.
Todas las dependencias (base, log, catalogo, notificacion, estado publico, subprocess) son inyectables.
Las transiciones se auditan con forma de hallazgo (severidad, regla, detalle, huella con id y estado).
"""
import json
import os
import signal
import subprocess
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Callable

from bastionlx.alertas.auditlog import LogAuditoria
from bastionlx.bastionado import buzon, catalogo, efectos
from bastionlx.bastionado.aprobacion import Aprobador, AprobadorDirecto
from bastionlx.bastionado.buzon import sanear
from bastionlx.bastionado.catalogo import Entorno, ErrorCatalogo
from bastionlx.bastionado.roles import Admin
from bastionlx.bastionado.solicitudes import PLAZO_INCIERTA_POR_DEFECTO, Solicitudes, _plazo_texto, hash_argv

ENTORNO_EJECUCION = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
TIMEOUT_EJECUCION = 120  # segundos; menor que el plazo de incierta (minimo 3 minutos en la configuracion)
CWD_EJECUCION = "/"
UMASK_EJECUCION = 0o022
MAX_SALIDA = 2048  # bytes guardados de stdout y de stderr, cada uno
MARCA_RECORTE = " [recortada]"

SALIDA_ERROR = 1
SALIDA_FALLIDA = 7
SALIDA_INCIERTA = 8
CODIGO_FINAL = {"ejecutada": 0, "fallida": SALIDA_FALLIDA, "incierta": SALIDA_INCIERTA}

REGLA_EJECUTANDO = "SOLICITUD-EJECUTANDO"
REGLA_EJECUTADA = "SOLICITUD-EJECUTADA"
REGLA_FALLIDA = "SOLICITUD-FALLIDA"
REGLA_INCIERTA = "SOLICITUD-INCIERTA"
REGLA_AUTOAPROBADA = "AUTOAPROBADA"
REGLA_RECHAZADA = "SOLICITUD-RECHAZADA"
REGLA_RESUELTA = "SOLICITUD-RESUELTA"
REGLA_RECHAZO_PREVIO = "SOLICITUD-NO-EJECUTABLE"
REGLA_SIN_EFECTO = "SOLICITUD-SIN-EFECTO"
REGLA_SEVERIDAD = "SOLICITUD-SEVERIDAD"
ORDEN_SEVERIDAD = {"critico": 0, "sospechoso": 1, "normal": 2}
REGLA_FINAL = {"ejecutada": (REGLA_EJECUTADA, "normal"), "fallida": (REGLA_FALLIDA, "sospechoso"),
               "incierta": (REGLA_INCIERTA, "sospechoso")}
MAX_MOTIVO = 200


@dataclass
class Dependencias:
    sol: Solicitudes
    log: LogAuditoria
    entorno: Entorno
    notificar: Callable[[list[dict]], None] = lambda hallazgos: None
    escribir_estado: Callable[[int], None] = lambda uid: None
    ejecutor: Callable = lambda argv, **opciones: ejecutar_proceso(argv, **opciones)
    aprobador: Aprobador = field(default_factory=AprobadorDirecto)
    timeout: float = TIMEOUT_EJECUCION
    avisos: list[str] = field(default_factory=list)


@dataclass
class Resultado:
    codigo: int
    mensaje: str
    estado: str | None = None


def _error(mensaje: str) -> Resultado:
    return Resultado(SALIDA_ERROR, mensaje)


def hallazgo(regla: str, severidad: str, s: dict, estado: str, texto: str) -> dict:
    """detalle con operacion, objetivo, grupos, severidad y argv completo; argv y hash_argv aparte."""
    return buzon.hallazgo_solicitud(regla, severidad, s, f"{regla}:{s['id']}:{estado}", texto)


def _notificar(dep: Dependencias, hallazgos: list[dict]) -> None:
    try:
        dep.notificar(hallazgos)
    except Exception as e:
        dep.avisos.append(f"fallo al notificar: {e}")


def _auditar(dep: Dependencias, hallazgos: list[dict]) -> None:
    """Mejor esfuerzo: log de auditoria y notificacion; los fallos quedan en avisos."""
    for h in hallazgos:
        try:
            dep.log.registrar(h)
        except Exception as e:
            dep.avisos.append(f"no se pudo escribir en el log de auditoria: {e}")
    _notificar(dep, hallazgos)


def _auditar_antes(dep: Dependencias, hallazgos: list[dict]) -> str | None:
    """Fail-closed: devuelve el error si no se pudo auditar (y entonces no se hace la transicion)."""
    try:
        for h in hallazgos:
            dep.log.registrar(h)
    except Exception as e:
        return f"no se pudo escribir el log de auditoria: {e}"
    return None


def _guardar_efecto(dep: Dependencias, id_: int, calcular: Callable[[], dict]) -> None:
    """Guarda el efecto esperado (2.8) de una solicitud que acaba de quedar ejecutada. Mejor esfuerzo: si falla,
    el scan vera la operacion como OP-SIN-APROBAR (falla hacia la alerta) y queda un aviso."""
    try:
        if not dep.sol.guardar_efecto(id_, calcular()):
            dep.avisos.append(f"no se pudo guardar el efecto esperado de #{id_}")
    except Exception as e:
        dep.avisos.append(f"no se pudo guardar el efecto esperado de #{id_}: {e}")


def _actualizar_estado(dep: Dependencias, uid: int) -> None:
    try:
        dep.escribir_estado(uid)
    except Exception as e:
        dep.avisos.append(f"no se pudo escribir el estado del uid {uid}: {getattr(e, 'strerror', None) or e}")


def acotar(dato) -> str:
    """stdout/stderr para `resultado`: como mucho MAX_SALIDA bytes, sin control ni ESC/ANSI."""
    if dato is None:
        return ""
    crudo = dato if isinstance(dato, bytes) else str(dato).encode("utf-8", "replace")
    recortado = len(crudo) > MAX_SALIDA
    texto = crudo[:MAX_SALIDA].decode("utf-8", "replace")
    texto = sanear(" ".join(texto.split()), MAX_SALIDA)
    limite = MAX_SALIDA - len(MARCA_RECORTE) if recortado else MAX_SALIDA
    texto = texto.encode("utf-8")[:limite].decode("utf-8", "ignore")
    return texto + MARCA_RECORTE if recortado else texto


def _resultado_texto(**datos) -> str:
    return json.dumps(datos, ensure_ascii=False, sort_keys=True)


def _obtener(dep: Dependencias, id_: int, estado: str) -> tuple[dict | None, Resultado | None]:
    s = dep.sol.obtener(id_)  # obtener rechaza antes las pendientes vencidas
    if s is None:
        return None, _error(f"no existe la solicitud #{id_}")
    if s["estado"] != estado:
        return None, _error(f"la solicitud #{id_} esta en estado '{s['estado']}', no '{estado}'")
    return s, None


# --- aprobar y ejecutar --------------------------------------------------------------------------

def _matar_grupo(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def ejecutar_proceso(argv: list[str], *, timeout: float, capture_output: bool = False, **opciones):
    """Como subprocess.run, pero el hijo abre su propia sesion (start_new_session) y, si vence el timeout o
    algo interrumpe la espera, se mata con SIGKILL TODO su grupo de procesos (tambien los nietos que
    hubiera dejado) y se espera al hijo. Relanza TimeoutExpired con la salida parcial."""
    if capture_output:
        opciones["stdout"] = opciones["stderr"] = subprocess.PIPE
    opciones["start_new_session"] = True
    with subprocess.Popen(argv, **opciones) as p:
        try:
            stdout, stderr = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired as e:
            _matar_grupo(p.pid)  # con start_new_session el pgid es el pid del hijo
            p.wait()
            raise subprocess.TimeoutExpired(argv, timeout, output=e.output, stderr=e.stderr) from None
        except BaseException:
            _matar_grupo(p.pid)
            p.wait()
            raise
    return subprocess.CompletedProcess(argv, p.returncode, stdout, stderr)


def _ejecutar(dep: Dependencias, argv: list[str]) -> tuple[str, str]:
    """Ejecuta sin shell, sin heredar el entorno ni el directorio ni la umask, sin stdin y en sesion propia.
    Devuelve (estado final, resultado)."""
    try:
        cp = dep.ejecutor(argv, shell=False, env=dict(ENTORNO_EJECUCION), close_fds=True, timeout=dep.timeout,
                          stdin=subprocess.DEVNULL, capture_output=True, cwd=CWD_EJECUCION, umask=UMASK_EJECUCION,
                          start_new_session=True)
    except subprocess.TimeoutExpired as e:  # el comando muere a mitad: puede haber dejado estado parcial
        return "incierta", _resultado_texto(codigo=None, error=f"timeout tras {dep.timeout} s",
                                            stdout=acotar(e.stdout), stderr=acotar(e.stderr))
    except Exception as e:
        return "incierta", _resultado_texto(codigo=None, error=sanear(f"{type(e).__name__}: {e}", 200),
                                            stdout="", stderr="")
    estado = "ejecutada" if cp.returncode == 0 else "fallida"
    return estado, _resultado_texto(codigo=cp.returncode, stdout=acotar(cp.stdout), stderr=acotar(cp.stderr))


def _es_proceso(dep: Dependencias, id_: int, verbo: str) -> Resultado | None:
    """Una solicitud de tipo proceso (cuarentena) no se aprueba ni se rechaza: se libera o se termina."""
    s = dep.sol.obtener(id_)
    if s is not None and s["tipo"] == "proceso":
        return _error(f"la solicitud #{id_} es un proceso en cuarentena: no se puede {verbo}; usa liberar o terminar")
    return None


def aprobar(dep: Dependencias, id_: int, admin: Admin) -> Resultado:
    """Aprueba y ejecuta. Codigo 0 ejecutada, 7 fallida, 8 incierta, 1 si no se ejecuto."""
    if not isinstance(admin, Admin):
        return _error("solo un admin puede aprobar")
    if (err := _es_proceso(dep, id_, "aprobar")) is not None:
        return err
    s, err = _obtener(dep, id_, "pendiente")
    if err:
        return err
    argv = s["argv"]
    if s["tipo"] != "operacion" or argv is None:
        return _error(f"la solicitud #{id_} no es una operacion ejecutable")
    if hash_argv(argv) != s["hash_argv"]:
        _auditar(dep, [hallazgo(REGLA_RECHAZO_PREVIO, "critico", s, "pendiente", "hash_argv no coincide: no se ejecuta")])
        return _error(f"el hash del argv de #{id_} no coincide: no se ejecuta")
    try:
        r = catalogo.validar(list(argv), dep.entorno)
    except ErrorCatalogo as e:
        _auditar(dep, [hallazgo(REGLA_RECHAZO_PREVIO, "sospechoso", s, "pendiente", f"no supera el catalogo: {e}")])
        return _error(f"la solicitud #{id_} ya no supera el catalogo: {e}")
    if r["argv_normalizado"] != argv:
        return _error(f"el argv guardado de #{id_} no esta normalizado: no se ejecuta")
    for aviso in dep.entorno.avisos:  # p. ej. sudoers no legible
        if aviso not in dep.avisos:
            dep.avisos.append(aviso)
    if ORDEN_SEVERIDAD[r["severidad"]] < ORDEN_SEVERIDAD.get(s["severidad"], 2):
        # recalculada con los datos de ahora (sudoers, GIDs): si sube, se guarda y se audita antes de seguir
        antes, s = s["severidad"], {**s, "severidad": r["severidad"]}
        fallo = _auditar_antes(dep, [hallazgo(REGLA_SEVERIDAD, r["severidad"], s, "pendiente",
                                              f"severidad recalculada al aprobar: {antes} -> {r['severidad']}")])
        if fallo:
            return _error(f"{fallo}; la solicitud #{id_} no se ejecuta y sigue pendiente")
        if not dep.sol.actualizar_severidad(id_, r["severidad"]):
            dep.avisos.append(f"no se pudo guardar la severidad recalculada de #{id_}")
    if not dep.aprobador.aprobar(s, admin):
        return _error(f"aprobacion de #{id_} no confirmada: no se ejecuta")

    autoaprobada = admin.uid == s["solicitante_uid"]
    previos = []
    if autoaprobada:
        previos.append(hallazgo(REGLA_AUTOAPROBADA, "critico", s, "ejecutando",
                                f"el admin {admin.nombre} aprueba su propia solicitud"))
    marca = " (autoaprobada)" if autoaprobada else ""
    previos.append(hallazgo(REGLA_EJECUTANDO, "normal", s, "ejecutando", f"aprobada por {admin.nombre}{marca}"))
    fallo = _auditar_antes(dep, previos)
    if fallo:
        return _error(f"{fallo}; la solicitud #{id_} no se ejecuta y sigue pendiente")
    if not dep.sol.pasar_a_ejecutando(id_, por=admin.nombre):
        _auditar(dep, [hallazgo(REGLA_SIN_EFECTO, "normal", s, "pendiente",
                                "no se ejecuta: ya no estaba pendiente o vencio su plazo")])
        return _error(f"la solicitud #{id_} ya no esta pendiente o vencio su plazo: no se ejecuta")
    _notificar(dep, previos)

    estado, resultado = _ejecutar(dep, argv)
    if not dep.sol.transicionar(id_, "ejecutando", estado, resultado=resultado):
        actual = dep.sol.obtener(id_)
        dep.avisos.append(f"#{id_} ya no estaba en 'ejecutando' al terminar (estado '{actual['estado']}');"
                          f" el comando termino como '{estado}': {resultado}")
        estado = actual["estado"]
    if estado == "ejecutada":
        _guardar_efecto(dep, id_, lambda: efectos.efecto_esperado(r, dep.entorno))
    regla, severidad = REGLA_FINAL.get(estado, (REGLA_INCIERTA, "sospechoso"))
    texto = f"{estado} (aprobada por {admin.nombre}{marca}): {sanear(resultado, 400)}"
    if estado == "incierta":
        texto += "; puede haber dejado estado parcial: resolver con 'resolver ID --ejecutada|--no-ejecutada'"
    _auditar(dep, [hallazgo(regla, severidad, s, estado, texto)])
    _actualizar_estado(dep, s["solicitante_uid"])
    return Resultado(CODIGO_FINAL.get(estado, SALIDA_INCIERTA), f"Solicitud #{id_}: {estado}{marca}. {resultado}", estado)


# --- rechazar, resolver, revisar -----------------------------------------------------------------

def rechazar(dep: Dependencias, id_: int, admin: Admin, motivo: str | None = None) -> Resultado:
    if not isinstance(admin, Admin):
        return _error("solo un admin puede rechazar")
    if (err := _es_proceso(dep, id_, "rechazar")) is not None:
        return err
    s, err = _obtener(dep, id_, "pendiente")
    if err:
        return err
    motivo = sanear(motivo or "", MAX_MOTIVO)
    resultado = f"rechazada por {admin.nombre}" + (f": {motivo}" if motivo else "")
    h = hallazgo(REGLA_RECHAZADA, "sospechoso", s, "rechazada", resultado)
    fallo = _auditar_antes(dep, [h])
    if fallo:
        return _error(f"{fallo}; la solicitud #{id_} no se rechaza")
    if not dep.sol.transicionar(id_, "pendiente", "rechazada", por=admin.nombre, resultado=resultado):
        _auditar(dep, [hallazgo(REGLA_SIN_EFECTO, "normal", s, "pendiente", "rechazo sin efecto: ya no estaba pendiente")])
        return _error(f"la solicitud #{id_} ya no esta pendiente")
    _notificar(dep, [h])
    _actualizar_estado(dep, s["solicitante_uid"])
    return Resultado(0, f"Solicitud #{id_} rechazada.", "rechazada")


def resolver(dep: Dependencias, id_: int, admin: Admin, ejecutada: bool) -> Resultado:
    """Solo desde incierta: el admin comprueba a mano y la da por ejecutada o por fallida."""
    if not isinstance(admin, Admin):
        return _error("solo un admin puede resolver")
    s, err = _obtener(dep, id_, "incierta")
    if err:
        return err
    a = "ejecutada" if ejecutada else "fallida"
    texto = f"resuelta por {admin.nombre} como {a}"
    h = hallazgo(REGLA_RESUELTA, "normal", s, a, texto)
    fallo = _auditar_antes(dep, [h])
    if fallo:
        return _error(f"{fallo}; la solicitud #{id_} no se resuelve")
    resultado = f"{texto}; antes: {s['resultado'] or '-'}"
    if not dep.sol.transicionar(id_, "incierta", a, por=admin.nombre, resultado=resultado):
        _auditar(dep, [hallazgo(REGLA_SIN_EFECTO, "normal", s, "incierta", "resolucion sin efecto: ya no estaba incierta")])
        return _error(f"la solicitud #{id_} ya no esta incierta")
    if ejecutada and s["tipo"] == "operacion" and s["argv"] is not None:  # el admin confirma que se aplico
        _guardar_efecto(dep, id_, lambda: efectos.efecto_de_argv(s["argv"], dep.entorno))
    _notificar(dep, [h])
    _actualizar_estado(dep, s["solicitante_uid"])
    return Resultado(0, f"Solicitud #{id_} resuelta como {a}.", a)


def revisar(dep: Dependencias, admin: Admin, plazo: timedelta = PLAZO_INCIERTA_POR_DEFECTO) -> Resultado:
    """Pasa a incierta las ejecutando de mas de `plazo` (marcar_inciertas), audita, notifica y lista las inciertas."""
    if not isinstance(admin, Admin):
        return _error("solo un admin puede revisar")
    ids = dep.sol.marcar_inciertas(plazo)
    hallazgos, uids = [], set()
    for i in ids:
        s = dep.sol.obtener(i)
        uids.add(s["solicitante_uid"])
        hallazgos.append(hallazgo(
            REGLA_INCIERTA, "sospechoso", s, "incierta",
            f"en ejecucion mas de {_plazo_texto(plazo)} (revisado por {admin.nombre}): puede haber dejado"
            f" estado parcial"))
    if hallazgos:
        _auditar(dep, hallazgos)
    for uid in sorted(uids):
        _actualizar_estado(dep, uid)
    lineas = [f"Pasadas a incierta: {len(ids)}", ""]
    inciertas = dep.sol.listar("incierta")
    if not inciertas:
        lineas.append("Sin solicitudes inciertas.")
    else:
        lineas.append("Inciertas pendientes de resolver (resolver ID --ejecutada|--no-ejecutada):")
    for s in inciertas:
        lineas.append(buzon.linea_listado(s))
    return Resultado(0, "\n".join(lineas))
