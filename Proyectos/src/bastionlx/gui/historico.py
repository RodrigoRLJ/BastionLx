"""Logica de la pestana Historico (Fase 5, bloque 5.4) SIN Tkinter: se prueba sin pantalla.

Dos comandos del nucleo, ambos de solo lectura: `auditoria --json` (con filtros --desde, --regla y --limite) y
`verificar-auditoria --json`. Los filtros se validan aqui con las mismas reglas que el CLI (cli.py) y se envian como
--opcion=valor (cliente.py), de modo que un valor nunca se interpreta como opcion. Lo invalido no llega al nucleo.

Todo lo que viene del log (detalles con comandos pedidos, nombres de usuario...) es texto de terceros: se sanea
(sin caracteres de control ni saltos de linea), se recorta, se muestra como texto plano y jamas se usa como argumento.
Solo se muestran los campos que da el nucleo (marca, regla, severidad, detalle, huella, hash, hash_previo).

Las llamadas van por `ejecutar_accion(accion, al_terminar, refrescar=False)` de la Aplicacion (hilo unico, una a la
vez; SinSesion vuelve al login). No hay refresco periodico: cada llamada autenticada renueva la inactividad.
"""

import json
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from bastionlx.gui.cliente import EntradaInvalida, SalidaInvalida, sanear
from bastionlx.gui.controlador import PRINCIPAL
from bastionlx.gui.solicitudes import _txt

LIMITE_DEFECTO, LIMITE_MIN, LIMITE_MAX = 100, 1, 1000  # igual que cli.py
MAX_REGLA = 64                                          # igual que cli.MAX_REGLA_AUDITORIA
RE_REGLA = re.compile(r"[A-Z][A-Z0-9_]*(?:-[A-Z0-9_]+)*", re.ASCII)  # igual que cli.RE_REGLA_EVENTO
RE_FECHA = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2})?", re.ASCII)  # cli.RE_FECHA_ISO
FORMATO_FECHA = "AAAA-MM-DD o AAAA-MM-DDTHH:MM:SS (UTC)"

MAX_CELDA = 100       # detalle en la tabla
MAX_DETALLE = 2000    # detalle en el panel
MAX_MENSAJE = 300
TIMEOUT_AUDITORIA = 60.0
TIMEOUT_VERIFICAR = 120.0  # recorre todo el log

SALIDA_INTEGRA, SALIDA_ROTA = 0, 5  # codigos documentados de verificar-auditoria (cli.py)
INTEGRA, ROTA, ERROR = "integra", "rota", "error"

# (clave, titulo, ancho): la fecha con segundos y microsegundos y la severidad ("sospechoso") se ven enteras
COLUMNAS = (("marca", "Fecha", 230), ("regla", "Regla", 190), ("severidad", "Severidad", 100),
            ("detalle", "Detalle", 520))


# ------------------------------------------------------------------ filtros

@dataclass(frozen=True)
class Filtros:
    desde: str | None = None
    regla: str | None = None
    limite: int = LIMITE_DEFECTO

    def argumentos(self) -> list:
        """Argumentos para cliente.py: valores como elementos aparte (el cliente emite --opcion=valor)."""
        args: list = ["--json"]
        if self.desde is not None:
            args += ["--desde", self.desde]
        if self.regla is not None:
            args += ["--regla", self.regla]
        args += ["--limite", str(self.limite)]
        return args


def _campo(valor, nombre: str) -> str:
    if valor is None:
        return ""
    if not isinstance(valor, str):
        raise EntradaInvalida(f"{nombre}: valor no valido")
    if any(unicodedata.category(c)[0] == "C" for c in valor):
        raise EntradaInvalida(f"{nombre}: contiene caracteres no permitidos")
    return valor.strip(" ")


def validar_filtros(desde=None, regla=None, limite=LIMITE_DEFECTO) -> Filtros:
    """Mismas reglas que el CLI. Vacio en desde/regla = sin filtro; limite vacio no vale. Si algo no es valido,
    EntradaInvalida con un mensaje para la linea de estado (sin eco del valor)."""
    d = _campo(desde, "Desde")
    if d:
        if not RE_FECHA.fullmatch(d):
            raise EntradaInvalida(f"Desde: usa {FORMATO_FECHA}")
        try:
            datetime.fromisoformat(d)
        except ValueError:
            raise EntradaInvalida(f"Desde: fecha inexistente; usa {FORMATO_FECHA}") from None
    r = _campo(regla, "Regla")
    if r and (len(r) > MAX_REGLA or not RE_REGLA.fullmatch(r)):
        raise EntradaInvalida("Regla: nombre de evento en MAYUSCULAS, digitos, _ y guiones (maximo 64)")
    if isinstance(limite, bool):
        raise EntradaInvalida("Limite: valor no valido")
    if isinstance(limite, int):
        limite = str(limite)
    lim = _campo(limite, "Limite")
    if not (lim.isascii() and lim.isdigit() and len(lim) <= 6 and LIMITE_MIN <= int(lim) <= LIMITE_MAX):
        raise EntradaInvalida(f"Limite: entero entre {LIMITE_MIN} y {LIMITE_MAX}")
    return Filtros(d or None, r or None, int(lim))


# ------------------------------------------------------------------ modelo de datos

@dataclass(frozen=True)
class Fila:
    marca: str
    regla: str
    severidad: str
    detalle: str          # recortado para la tabla
    lineas: tuple[str, ...]  # "campo: valor" para el panel, todas saneadas y de una sola linea

    def valores(self) -> tuple[str, ...]:
        return (self.marca, self.regla, self.severidad, self.detalle)

    @property
    def texto(self) -> str:
        return "\n".join(self.lineas)  # los saltos de linea son nuestros: el contenido no los lleva


@dataclass(frozen=True)
class ResultadoConsulta:
    filas: tuple[Fila, ...]
    devueltas: str
    ilegibles: str


@dataclass(frozen=True)
class ResultadoVerificacion:
    estado: str   # INTEGRA | ROTA | ERROR
    codigo: int
    mensaje: str  # una linea para la linea de estado
    texto: str    # para el panel de detalle

    @property
    def integra(self) -> bool:
        return self.estado == INTEGRA


def _entero(valor) -> str:
    return _txt(valor, 12) if isinstance(valor, int) and not isinstance(valor, bool) else "?"


def parsear_auditoria(datos, tope: int = LIMITE_MAX) -> ResultadoConsulta:
    """JSON de `auditoria --json` -> filas saneadas, como mucho `tope` (el limite pedido, max. 1000)."""
    if not isinstance(datos, dict) or not isinstance(datos.get("entradas"), list):
        raise SalidaInvalida("El nucleo devolvio un historico no valido")
    tope = max(LIMITE_MIN, min(LIMITE_MAX, tope if isinstance(tope, int) and not isinstance(tope, bool)
                               else LIMITE_DEFECTO))
    filas = []
    for e in datos["entradas"]:
        if len(filas) >= tope:
            break
        if not isinstance(e, dict):
            continue
        marca, regla = _txt(e.get("marca"), 40), _txt(e.get("regla"), MAX_REGLA)
        sev = _txt(e.get("severidad"), 20)
        lineas = (f"marca: {marca}", f"regla: {regla}", f"severidad: {sev}",
                  f"detalle: {_txt(e.get('detalle'), MAX_DETALLE)}", f"huella: {_txt(e.get('huella'), 200)}",
                  f"hash: {_txt(e.get('hash'), 128)}", f"hash_previo: {_txt(e.get('hash_previo'), 128)}")
        filas.append(Fila(marca, regla, sev, _txt(e.get("detalle"), MAX_CELDA), lineas))
    return ResultadoConsulta(tuple(filas), _entero(datos.get("devueltas")), _entero(datos.get("lineas_ilegibles")))


def _json_unico(salida: str):
    lineas = salida.splitlines()
    if len(lineas) != 1 or not lineas[0].strip():
        return None
    try:
        return json.loads(lineas[0])
    except ValueError:
        return None


def interpretar_verificacion(codigo: int, salida: str, error: str, token: str = "") -> ResultadoVerificacion:
    """Codigo de salida + JSON de `verificar-auditoria --json` -> resultado inequivoco.
    0 y JSON {integra: true, codigo_salida: 0}: INTEGRA. 5: ROTA (con JSON coherente, o sin el: 5 solo significa
    cadena rota). Cualquier otra cosa (codigo desconocido, salida vacia, ambigua o contradictoria) es ERROR:
    nunca se da por integra."""
    msg_err = sanear(error.replace(token, "***") if token else error, MAX_MENSAJE)
    datos = _json_unico(salida) if isinstance(salida, str) else None
    if codigo == SALIDA_INTEGRA:
        if (isinstance(datos, dict) and datos.get("integra") is True and datos.get("codigo_salida") == 0
                and datos.get("linea") is None):
            return ResultadoVerificacion(INTEGRA, 0, "Cadena de auditoria INTEGRA",
                                         "Cadena de auditoria INTEGRA (codigo de salida 0).\n"
                                         "El nucleo no informa del numero de entradas verificadas.")
        return _error(0, "respuesta vacia o ambigua: no se puede afirmar que la cadena sea integra")
    if codigo == SALIDA_ROTA:
        if isinstance(datos, dict) and datos.get("integra") is True:
            return _error(5, "respuesta contradictoria: no se puede afirmar que la cadena sea integra")
        linea, motivo = None, ""
        if isinstance(datos, dict):
            if isinstance(datos.get("codigo_salida"), int) and datos["codigo_salida"] != SALIDA_ROTA:
                return _error(5, "respuesta contradictoria del nucleo")
            linea = _entero(datos["linea"]) if datos.get("linea") is not None else None
            motivo = _txt(datos.get("motivo"), 200) if datos.get("motivo") is not None else ""
        if not motivo:
            motivo = msg_err
        donde = f" en la linea {linea}" if linea is not None else ""
        breve = f"Cadena de auditoria ROTA (codigo 5){donde}" + (f": {motivo}" if motivo else "")
        return ResultadoVerificacion(ROTA, 5, sanear(breve, MAX_MENSAJE),
                                     "Cadena de auditoria ROTA (codigo de salida 5).\n"
                                     f"Primera linea rota: {linea if linea is not None else 'no indicada'}\n"
                                     f"Motivo: {motivo or 'no indicado'}")
    return _error(codigo, msg_err or "codigo de salida no documentado")


def _error(codigo, motivo: str) -> ResultadoVerificacion:
    cod = codigo if isinstance(codigo, int) and not isinstance(codigo, bool) else "?"
    breve = sanear(f"ERROR del nucleo al verificar (codigo {cod}): {motivo}", MAX_MENSAJE)
    return ResultadoVerificacion(ERROR, codigo if isinstance(codigo, int) else -1, breve,
                                 breve + "\nLa cadena NO se ha podido verificar.")


# ------------------------------------------------------------------ acciones (se ejecutan en el hilo de trabajo)

def accion_auditoria(filtros: Filtros) -> Callable:
    f = validar_filtros(filtros.desde, filtros.regla, filtros.limite)  # revalida: nunca se envia lo no validado

    def accion(cliente, token):
        datos = cliente.ejecutar_json("auditoria", f.argumentos(), token, timeout=TIMEOUT_AUDITORIA)
        return parsear_auditoria(datos, f.limite)
    return accion


def accion_verificar() -> Callable:
    def accion(cliente, token):
        codigo, salida, error = cliente.ejecutar("verificar-auditoria", ("--json",), token,
                                                 timeout=TIMEOUT_VERIFICAR)
        return interpretar_verificacion(codigo, salida, error, token)
    return accion


# ------------------------------------------------------------------ modelo con estado (sin Tk)

class ModeloHistorico:
    """Estado de la pestana. `ejecutar_accion` es Aplicacion.ejecutar_accion; `al_cambiar()` avisa a la vista
    (siempre en el hilo de Tk)."""

    def __init__(self, ejecutar_accion: Callable, al_cambiar: Callable[[], None] = lambda: None):
        self._ejecutar = ejecutar_accion
        self._al_cambiar = al_cambiar
        self.filas: tuple[Fila, ...] = ()
        self.seleccion: int | None = None     # indice en filas
        self.verificacion: ResultadoVerificacion | None = None  # si no es None, el panel muestra este resultado
        self.mensaje = ""
        self.ocupado = False
        self.externo = False
        self.cargada = False
        self.activo = True

    def __repr__(self) -> str:
        return f"ModeloHistorico(filas={len(self.filas)})"

    __str__ = __repr__

    def botones_activos(self) -> bool:
        return self.activo and not (self.ocupado or self.externo)

    def texto_detalle(self) -> str:
        if self.verificacion is not None:
            return self.verificacion.texto
        if self.seleccion is not None and 0 <= self.seleccion < len(self.filas):
            return self.filas[self.seleccion].texto
        return ""

    def _cambio(self) -> None:
        if self.activo:
            self._al_cambiar()

    def _lanzar(self, accion: Callable, fin: Callable) -> bool:
        if not self.activo or self.ocupado or self.externo:
            return False
        self.ocupado = True  # antes de lanzar: un ejecutor sincrono (tests) llama al callback dentro

        def al_terminar(t) -> None:
            self.ocupado = False
            if t.pantalla != PRINCIPAL:  # login o restringida: la vista ya no existe
                self.activo = False
                return
            try:
                fin(t)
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

    # -------------------------------------------------------------- operaciones de la vista

    def abrir(self) -> bool:
        """Primera vez que se abre la pestana: consulta con los filtros por defecto. Despues, solo Consultar."""
        if self.cargada or self.ocupado:
            return False
        return self.consultar()

    def consultar(self, desde=None, regla=None, limite=LIMITE_DEFECTO) -> bool:
        """Valida los filtros; si no valen, mensaje y NO se llama al nucleo."""
        try:
            f = validar_filtros(desde, regla, limite)
            accion = accion_auditoria(f)
        except EntradaInvalida as e:
            self.mensaje = sanear(str(e), MAX_MENSAJE)
            self._cambio()
            return False
        return self._lanzar(accion, self._fin_consulta)

    def verificar(self) -> bool:
        return self._lanzar(accion_verificar(), self._fin_verificacion)

    def seleccionar(self, indice: int | None) -> None:
        if indice is not None and not (isinstance(indice, int) and 0 <= indice < len(self.filas)):
            indice = None
        if indice is None and self.verificacion is not None:
            return  # deseleccionar no oculta el resultado de la verificacion
        self.seleccion = indice
        if indice is not None:
            self.verificacion = None
        self._cambio()

    # -------------------------------------------------------------- resultados

    def _fin_consulta(self, t) -> None:
        if not t.exito or not isinstance(t.valor, ResultadoConsulta):
            self.mensaje = sanear(t.mensaje, MAX_MENSAJE) or "No se pudo consultar el historico"
            return
        r = t.valor
        self.filas, self.seleccion, self.verificacion, self.cargada = r.filas, None, None, True
        self.mensaje = (f"{len(r.filas)} entrada(s), las mas recientes primero"
                        + (f"; {r.ilegibles} linea(s) ilegible(s) ignorada(s)" if r.ilegibles not in ("0", "?")
                           else ""))

    def _fin_verificacion(self, t) -> None:
        if not t.exito or not isinstance(t.valor, ResultadoVerificacion):
            self.mensaje = sanear(t.mensaje, MAX_MENSAJE) or "No se pudo verificar la cadena"
            return
        self.verificacion = t.valor
        self.seleccion = None
        self.mensaje = t.valor.mensaje
