"""Logica de la pestana Solicitudes (Fase 5, bloque 5.3) SIN Tkinter: se prueba sin pantalla.

Todo lo que viene del nucleo (nombres, comandos, argv, cmdline, resultados) es texto de terceros: se sanea (sin
caracteres de control ni saltos de linea) y se recorta antes de llegar a la vista. Nunca se interpreta ni se usa
como argumento: las unicas ordenes que se construyen llevan el ID numerico de una fila y, en rechazar, el motivo
que escribe el admin (como --motivo=valor, validado por cliente.py).

Las llamadas al nucleo van por `ejecutar_accion(accion, al_terminar, refrescar=False)` de la Aplicacion (hilo unico
de trabajo, una a la vez; SinSesion vuelve al login; sudo y tiempo agotado se muestran sin salir).
"""

import shlex
from collections.abc import Callable
from dataclasses import dataclass

from bastionlx.gui.cliente import EntradaInvalida, ErrorNucleo, SalidaInvalida, sanear
from bastionlx.gui.controlador import PRINCIPAL

MAX_MOTIVO = 200  # igual que ejecutor.MAX_MOTIVO del nucleo (el nucleo recorta a esa longitud)
MAX_FILAS = 1000
MAX_CELDA = 80
MAX_TEXTO = 200
MAX_COMANDO = 1000
MAX_ARGV = 100  # elementos de argv que se muestran
MAX_ENTRADA = 20000  # se corta el texto bruto antes de sanearlo (evita trabajar sobre megabytes)
MAX_MENSAJE = 300

TIMEOUT_DEFECTO = 30.0
TIMEOUT_APROBAR = 150.0  # el nucleo ejecuta el comando hasta 120 s (ejecutor.TIMEOUT_EJECUCION)
CODIGOS_RESULTADO = (7, 8)  # aprobar/liberar/terminar: se intento y termino fallida (7) o incierta (8)

TIPO_OPERACION = "operacion"
TIPO_PROCESO = "proceso"
ESTADO_PENDIENTE = "pendiente"

VERBOS = {
    "aprobar": ("Aprobar", "Se EJECUTARA el comando de la solicitud con privilegios de administracion."),
    "rechazar": ("Rechazar", "La solicitud se marcara como rechazada y no se ejecutara."),
    "liberar": ("Liberar", "Se reanudara el proceso en cuarentena (SIGCONT)."),
    "terminar": ("Terminar", "Se MATARA el proceso en cuarentena (SIGKILL). No se deshace."),
}
COLUMNAS = (("id", "ID", 50), ("tipo", "Tipo", 80), ("solicitante", "Solicitante", 110),
            ("severidad", "Severidad", 100), ("estado", "Estado", 80), ("creada", "Fecha", 230),
            ("descripcion", "Comando o descripcion", 320))


# ------------------------------------------------------------------ texto no confiable

def _txt(valor, limite: int = MAX_TEXTO) -> str:
    """Cualquier valor del JSON -> una linea saneada y recortada ("-" si no hay dato, "?" si el tipo es raro)."""
    if valor is None:
        return "-"
    if isinstance(valor, bool):
        return "si" if valor else "no"
    if isinstance(valor, int):
        try:
            valor = str(valor)
        except ValueError:  # enteros gigantes
            return "?"
    if not isinstance(valor, str):
        return "?"
    return sanear(valor[:MAX_ENTRADA], limite) or "-"


def _id_valido(valor) -> bool:
    return isinstance(valor, int) and not isinstance(valor, bool) and 0 < valor < 10 ** 9


def validar_id(valor) -> int:
    """ID de solicitud: entero > 0 o cadena de digitos ASCII (sin signo ni guion). Si no, EntradaInvalida."""
    if isinstance(valor, bool):
        raise EntradaInvalida("ID de solicitud no valido")
    if isinstance(valor, str):
        if not (valor.isascii() and valor.isdigit() and len(valor) <= 9):
            raise EntradaInvalida("ID de solicitud no valido")
        valor = int(valor)
    if not _id_valido(valor):
        raise EntradaInvalida("ID de solicitud no valido")
    return valor


def _argv_texto(argv, limite: int = MAX_COMANDO) -> str:
    """argv (lista de cadenas) -> texto para MOSTRAR: cada elemento saneado y entrecomillado. Nada se ejecuta."""
    if not isinstance(argv, list):
        return "-"
    partes = [shlex.quote(_txt(a, limite)) if isinstance(a, str) else "?" for a in argv[:MAX_ARGV]]
    if len(argv) > MAX_ARGV:
        partes.append("...")
    return sanear(" ".join(partes), limite) or "-"


def _proceso_texto(p, limite: int) -> str:
    if not isinstance(p, dict):
        return "-"
    return sanear(f"{_txt(p.get('nombre'), 64)} (pid {_txt(p.get('pid'), 12)}) {_txt(p.get('cmdline'), limite)}",
                  limite)


def _descripcion(s: dict, limite: int) -> str:
    if s.get("tipo") == TIPO_PROCESO:
        return _proceso_texto(s.get("proceso"), limite)
    if s.get("argv") is not None:
        return _argv_texto(s.get("argv"), limite)
    return sanear(f"{_txt(s.get('operacion'), 64)} {_txt(s.get('objetivo'), 64)}", limite) or "-"


# ------------------------------------------------------------------ modelo de datos

@dataclass(frozen=True)
class Fila:
    id: int
    tipo: str
    solicitante: str
    severidad: str
    estado: str
    creada: str
    descripcion: str

    def valores(self) -> tuple[str, ...]:
        return (str(self.id), self.tipo, self.solicitante, self.severidad, self.estado, self.creada,
                self.descripcion)


@dataclass(frozen=True)
class Detalle:
    id: int
    tipo: str
    estado: str
    solicitante: str
    lineas: tuple[str, ...]  # "campo: valor", cada una saneada y de una sola linea
    descripcion: str         # el comando (operacion) o el proceso, tal como lo devuelve `ver`, saneado

    @property
    def texto(self) -> str:
        """Para el panel: las lineas unidas con nuestros propios saltos de linea (el contenido no los lleva)."""
        return "\n".join(self.lineas)


@dataclass(frozen=True)
class ResultadoAccion:
    codigo: int
    mensaje: str


def parsear_pendientes(datos) -> tuple[Fila, ...]:
    if not isinstance(datos, dict) or not isinstance(datos.get("pendientes"), list):
        raise SalidaInvalida("El nucleo devolvio una lista de solicitudes no valida")
    filas = []
    for s in datos["pendientes"][:MAX_FILAS]:
        if not isinstance(s, dict) or not _id_valido(s.get("id")):
            continue  # sin ID valido no se puede actuar sobre ella
        filas.append(Fila(s["id"], _txt(s.get("tipo"), 20), _txt(s.get("solicitante"), 64),
                          _txt(s.get("severidad"), 20), _txt(s.get("estado"), 20), _txt(s.get("creada"), 40),
                          _descripcion(s, MAX_CELDA)))
    return tuple(filas)


def parsear_detalle(datos, id_esperado: int | None = None) -> Detalle:
    if not isinstance(datos, dict) or not _id_valido(datos.get("id")):
        raise SalidaInvalida("El nucleo devolvio una solicitud no valida")
    if id_esperado is not None and datos["id"] != id_esperado:
        raise SalidaInvalida("El nucleo devolvio otra solicitud")
    tipo = _txt(datos.get("tipo"), 20)
    lineas = [f"id: {datos['id']}", f"tipo: {tipo}",
              f"solicitante: {_txt(datos.get('solicitante'), 64)} (uid {_txt(datos.get('uid'), 12)})",
              f"severidad: {_txt(datos.get('severidad'), 20)}", f"estado: {_txt(datos.get('estado'), 20)}",
              f"creada: {_txt(datos.get('creada'), 40)}"]
    if tipo == TIPO_PROCESO:
        p = datos.get("proceso") if isinstance(datos.get("proceso"), dict) else {}
        lineas += [f"pid: {_txt(p.get('pid'), 12)}", f"nombre: {_txt(p.get('nombre'), 64)}",
                   f"exe: {_txt(p.get('exe'), MAX_TEXTO)}", f"usuario: {_txt(p.get('usuario'), 64)}",
                   f"regla: {_txt(p.get('regla'), 40)}", f"cmdline: {_txt(p.get('cmdline'), MAX_COMANDO)}",
                   f"hash: {_txt(datos.get('hash_proceso'), 128)}"]
    else:
        grupos = datos.get("grupos")
        grupos_t = ",".join(_txt(g, 64) for g in grupos[:MAX_ARGV]) if isinstance(grupos, list) else "-"
        lineas += [f"operacion: {_txt(datos.get('operacion'), 64)}", f"objetivo: {_txt(datos.get('objetivo'), 64)}",
                   f"grupos: {sanear(grupos_t, MAX_TEXTO) or '-'}", f"argv: {_argv_texto(datos.get('argv'))}",
                   f"hash_argv: {_txt(datos.get('hash_argv'), 128)}"]
    lineas.append(f"resultado: {_txt(datos.get('resultado'), 400)}")
    return Detalle(datos["id"], tipo, _txt(datos.get("estado"), 20), _txt(datos.get("solicitante"), 64),
                   tuple(lineas), _descripcion(datos, MAX_COMANDO))


# ------------------------------------------------------------------ decision de botones

def acciones_permitidas(tipo: str, estado: str) -> tuple[str, ...]:
    """Que verbos se pueden pedir sobre una solicitud (las reglas finas las decide el nucleo)."""
    if estado != ESTADO_PENDIENTE:
        return ()
    if tipo == TIPO_OPERACION:
        return ("aprobar", "rechazar")
    if tipo == TIPO_PROCESO:  # proceso en cuarentena: se libera o se termina (el nucleo no deja aprobar/rechazar)
        return ("liberar", "terminar")
    return ()


def es_cuarentena(tipo: str, estado: str) -> bool:
    return tipo == TIPO_PROCESO and estado == ESTADO_PENDIENTE


def estado_botones(tipo: str | None, estado: str | None, ocupado: bool) -> dict[str, tuple[bool, bool]]:
    """verbo -> (visible, activo). Aprobar y Rechazar siempre se ven; Liberar y Terminar solo en cuarentena.
    Sin seleccion (tipo None) o con una llamada en curso, todo desactivado."""
    permitidas = () if tipo is None or estado is None else acciones_permitidas(tipo, estado)
    cuarentena = tipo is not None and estado is not None and es_cuarentena(tipo, estado)
    return {v: ((v in ("aprobar", "rechazar")) or cuarentena, (v in permitidas) and not ocupado) for v in VERBOS}


# ------------------------------------------------------------------ acciones (se ejecutan en el hilo de trabajo)

def accion_pendientes() -> Callable:
    def accion(cliente, token):
        return parsear_pendientes(cliente.ejecutar_json("pendientes", ("--json",), token))
    return accion


def accion_ver(id_) -> Callable:
    ident = validar_id(id_)

    def accion(cliente, token):
        return parsear_detalle(cliente.ejecutar_json("ver", (str(ident), "--json"), token), ident)
    return accion


def accion_decidir(verbo: str, id_, motivo: str | None = None) -> Callable:
    """aprobar | rechazar | liberar | terminar sobre el ID. El motivo solo vale en rechazar: se sanea y se recorta y
    cliente.py lo emite como --motivo=valor. Sin --json en el nucleo: se usa su texto (saneado)."""
    if verbo not in VERBOS:
        raise EntradaInvalida("accion no permitida")
    ident = validar_id(id_)
    args: list[str] = [str(ident)]
    if motivo is not None and not isinstance(motivo, str):
        raise EntradaInvalida("motivo no valido")
    if verbo == "rechazar":
        m = sanear(motivo[:MAX_ENTRADA], MAX_MOTIVO) if motivo else ""
        if m:
            args += ["--motivo", m]
    elif motivo:
        raise EntradaInvalida("motivo no valido")
    timeout = TIMEOUT_APROBAR if verbo == "aprobar" else TIMEOUT_DEFECTO

    def accion(cliente, token):
        codigo, salida, error = cliente.ejecutar(verbo, args, token, timeout=timeout)
        if codigo == 0:
            return ResultadoAccion(0, sanear(salida, MAX_MENSAJE) or "Hecho")
        msg = sanear(error.replace(token, "***") if token else error, MAX_MENSAJE)
        if codigo in CODIGOS_RESULTADO:  # se intento: el resultado (fallida/incierta) es informacion, no un fallo
            return ResultadoAccion(codigo, msg or f"la solicitud #{ident} no termino bien (codigo {codigo})")
        raise ErrorNucleo(msg or f"error del nucleo (codigo {codigo})")
    return accion


# ------------------------------------------------------------------ modelo con estado (sin Tk)

class ModeloSolicitudes:
    """Estado de la pestana. `ejecutar_accion` es Aplicacion.ejecutar_accion; `al_cambiar()` avisa a la vista
    (siempre en el hilo de Tk). La carga de la lista y del detalle y las decisiones pasan por una unica llamada
    a la vez; si llega una peticion con otra en curso, se encola lo imprescindible y se atiende al terminar."""

    def __init__(self, ejecutar_accion: Callable, al_cambiar: Callable[[], None] = lambda: None):
        self._ejecutar = ejecutar_accion
        self._al_cambiar = al_cambiar
        self.filas: tuple[Fila, ...] = ()
        self.seleccion: int | None = None
        self.detalle: Detalle | None = None
        self.mensaje = ""
        self.ocupado = False   # una llamada de este modelo en curso
        self.externo = False   # otra llamada de la aplicacion en curso (la vista lo pone via ocupado())
        self.cargada = False
        self.activo = True     # False cuando la pantalla se sustituyo (login): ya no se toca nada
        self._recarga = False
        self._detalle_fallido: int | None = None

    def __repr__(self) -> str:
        return f"ModeloSolicitudes(filas={len(self.filas)})"

    __str__ = __repr__

    # -------------------------------------------------------------- consultas

    def fila_seleccionada(self) -> Fila | None:
        return next((f for f in self.filas if f.id == self.seleccion), None)

    def detalle_actual(self) -> Detalle | None:
        d = self.detalle
        return d if d is not None and d.id == self.seleccion else None

    def botones(self) -> dict[str, tuple[bool, bool]]:
        """Los botones solo se activan con el detalle cargado: es lo que se muestra en la confirmacion."""
        d = self.detalle_actual()
        return estado_botones(None if d is None else d.tipo, None if d is None else d.estado,
                              self.ocupado or self.externo)

    def lineas_confirmacion(self, verbo: str) -> list[str]:
        d = self.detalle_actual()
        if d is None or verbo not in VERBOS:
            return []
        nombre, aviso = VERBOS[verbo]
        etiqueta = "Proceso" if d.tipo == TIPO_PROCESO else "Comando"
        return [f"Accion: {nombre}", f"Solicitud: #{d.id} ({d.tipo}), solicitante {d.solicitante}",
                f"{etiqueta}: {d.descripcion}", aviso]

    # -------------------------------------------------------------- lanzamiento

    def _cambio(self) -> None:
        if self.activo:
            self._al_cambiar()

    def _lanzar(self, accion: Callable, fin: Callable) -> bool:
        if not self.activo or self.ocupado:
            return False
        self.ocupado = True  # antes de lanzar: un ejecutor sincrono (tests) llama al callback dentro

        def al_terminar(t) -> None:
            self.ocupado = False
            if t.pantalla != PRINCIPAL:  # login o restringida: la vista ya no existe
                self.activo = False
                return
            try:
                fin(t)
                self._siguiente()
            finally:
                self._cambio()

        try:
            aceptada = self._ejecutar(accion, al_terminar, refrescar=False)
        except Exception:
            self.ocupado = False
            raise
        if not aceptada:
            self.ocupado = False
            self.mensaje = "Hay otra operacion en curso: espera un momento"
            self._cambio()
        return bool(aceptada)

    def _siguiente(self) -> None:
        if self._recarga:
            self._recarga = False
            if not self._lanzar(accion_pendientes(), self._fin_lista):
                self._recarga = True
        elif self.seleccion is not None and self.detalle is None and self._detalle_fallido != self.seleccion:
            self._lanzar(accion_ver(self.seleccion), self._fin_detalle_de(self.seleccion))

    # -------------------------------------------------------------- operaciones de la vista

    def abrir(self) -> bool:
        """Primera vez que se abre la pestana: carga la lista. Despues solo Actualizar o una accion."""
        if self.cargada or self.ocupado:
            return False
        return self.actualizar()

    def actualizar(self) -> bool:
        self._recarga = True
        if self.ocupado:
            return False
        self._siguiente()
        return not self._recarga  # _siguiente lo deja a True si la aplicacion rechazo la llamada

    def seleccionar(self, id_: int | None) -> None:
        if id_ == self.seleccion:
            return
        if id_ is not None and not any(f.id == id_ for f in self.filas):
            id_ = None
        self.seleccion, self.detalle, self._detalle_fallido = id_, None, None
        if id_ is not None and not self.ocupado:
            self._siguiente()
        self._cambio()

    def decidir(self, verbo: str, confirmado: bool, motivo: str | None = None) -> bool:
        """Solo con confirmado is True y el detalle cargado, y si el verbo corresponde al tipo y estado de la
        solicitud. Sin confirmacion no se ejecuta nada. -> True si se lanzo la llamada."""
        if confirmado is not True or not self.activo:
            return False
        d = self.detalle_actual()
        if verbo not in VERBOS or d is None or verbo not in acciones_permitidas(d.tipo, d.estado):
            self.mensaje = "Accion no disponible para esta solicitud"
            self._cambio()
            return False
        if self.ocupado or self.externo:
            return False
        try:
            accion = accion_decidir(verbo, d.id, motivo if verbo == "rechazar" else None)
        except EntradaInvalida as e:
            self.mensaje = sanear(str(e))
            self._cambio()
            return False
        return self._lanzar(accion, self._fin_decision)

    # -------------------------------------------------------------- resultados

    def _fin_lista(self, t) -> None:
        if not t.exito:
            self.mensaje = sanear(t.mensaje, MAX_MENSAJE)
            return
        self.filas = tuple(f for f in (t.valor or ()) if isinstance(f, Fila))
        self.cargada = True
        if self.seleccion is not None:
            self.detalle = None  # el estado pudo cambiar: se vuelve a pedir
            self._detalle_fallido = None
            if self.fila_seleccionada() is None:
                self.seleccion = None

    def _fin_detalle_de(self, id_: int) -> Callable:
        def fin(t) -> None:
            if t.exito:
                if self.seleccion == id_ and isinstance(t.valor, Detalle):
                    self.detalle = t.valor
            else:
                self._detalle_fallido = id_
                self.mensaje = sanear(t.mensaje, MAX_MENSAJE)
        return fin

    def _fin_decision(self, t) -> None:
        if not t.exito:
            self.mensaje = sanear(t.mensaje, MAX_MENSAJE)
            return
        self.mensaje = sanear(getattr(t.valor, "mensaje", "") or "Hecho", MAX_MENSAJE)
        self.detalle = None
        self._recarga = True  # tras una accion que se llego a intentar se recarga la lista
