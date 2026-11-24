"""Logica de la pestana Sistema (Fase 5, bloque 5.5) SIN Tkinter: se prueba sin pantalla.

Comandos del nucleo (todos exigen sesion; token solo por stdin, valores como --opcion=valor):
- `scan --json`: codigos 0, 2, 3, 4 y 6 son RESULTADOS (el JSON lleva `codigo_salida`); 1 y el resto son errores.
- `show baseline --json` y `show hallazgos --json [--limite=N]`: solo lectura.
- `init-baseline` (sin --json): crea una baseline nueva; stdout "Baseline N guardada en RUTA"; 0 o 4 (incompleta).
- `resolver ID --ejecutada|--no-ejecutada` (sin --json): solo sobre solicitudes en estado `incierta`.
- `revisar` (sin --json): pasa a incierta las ejecuciones colgadas y lista las inciertas (texto).
Sin --json el texto se interpreta de forma DEFENSIVA (expresiones regulares estrictas): una salida que no encaja se
muestra como error del nucleo, nunca como "todo bien". Un codigo desconocido, una salida vacia o contradictoria, igual.

Todo lo que viene del nucleo o del sistema auditado (rutas, nombres, usuarios, hashes, detalles) es texto de
terceros: se sanea (sin caracteres de control ni saltos de linea), se recorta, se muestra como texto plano y jamas
se usa como argumento ni se interpreta. Las unicas ordenes llevan valores fijos, el ID numerico validado y el limite.

Las llamadas van por `ejecutar_accion(accion, al_terminar, refrescar=False)` de la Aplicacion (hilo unico, una a la
vez; SinSesion vuelve al login). No hay ejecucion automatica ni refresco periodico: solo por accion del usuario.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from bastionlx.gui.cliente import EntradaInvalida, TIMEOUT_MAXIMO, sanear
from bastionlx.gui.controlador import PRINCIPAL
from bastionlx.gui.historico import _json_unico
from bastionlx.gui.solicitudes import Detalle, _id_valido, _txt, accion_ver, validar_id

MAX_FILAS = 1000
MAX_CELDA = 100
MAX_DETALLE = 2000
MAX_MENSAJE = 300
MAX_ENTRADA = 20000
MAX_SALIDA = 8_000_000  # bytes de stdout que se aceptan para interpretar (un scan --json es una sola linea)
MAX_LINEAS_ERROR = 10

LIMITE_DEFECTO, LIMITE_MIN, LIMITE_MAX = 20, 1, 1000  # show hallazgos --limite (20 por defecto en el CLI)
PALABRA_BASELINE = "BASELINE"

TIMEOUT_SCAN = TIMEOUT_MAXIMO  # 600 s: el scan lee usuarios, sudoers y procesos y puede tardar
TIMEOUT_INIT_BASELINE = 300.0
TIMEOUT_SHOW = 60.0
TIMEOUT_REVISAR = 60.0
TIMEOUT_RESOLVER = 30.0

NIVEL_OK, NIVEL_ATENCION, NIVEL_ERROR = "ok", "atencion", "error"
ETIQUETAS = {NIVEL_OK: "OK", NIVEL_ATENCION: "ATENCION", NIVEL_ERROR: "ERROR"}

# codigos documentados de scan (cli.py): (nivel, significado). El 1 (error de uso, p. ej. sin baseline) y cualquier
# otro codigo son errores.
CODIGOS_SCAN = {
    0: (NIVEL_OK, "sin hallazgos sospechosos ni criticos"),
    2: (NIVEL_ATENCION, "hay hallazgos SOSPECHOSOS"),
    3: (NIVEL_ATENCION, "hay hallazgos CRITICOS"),
    4: (NIVEL_ATENCION, "verificacion INCOMPLETA: alguna fuente no se pudo leer"),
    6: (NIVEL_ATENCION, "scan hecho, pero NO se pudo escribir el log de auditoria"),
}
CODIGOS_INIT_BASELINE = {
    0: (NIVEL_OK, "baseline guardada"),
    4: (NIVEL_ATENCION, "baseline guardada pero INCOMPLETA: alguna fuente no se pudo leer"),
}

RE_BASELINE_GUARDADA = re.compile(r"Baseline ([0-9]{1,9}) guardada en (.{1,500})")
RE_RESUELTA = re.compile(r"Solicitud #([0-9]{1,9}) resuelta como (ejecutada|fallida)\.")
RE_PASADAS = re.compile(r"Pasadas a incierta: ([0-9]{1,9})")
RE_FILA_INCIERTA = re.compile(r"#([0-9]{1,9}) +(.*)")
TEXTO_SIN_INCIERTAS = "Sin solicitudes inciertas."
TEXTO_CABECERA_INCIERTAS = "Inciertas pendientes de resolver"

TITULOS_SCAN = ("Severidad", "Regla", "Detalle", "Autorizado")
TITULOS_HALLAZGOS = ("ID", "Severidad", "Regla", "Detalle")
TITULOS_BASELINE = ("Tipo", "Nombre", "Datos")
TITULOS_INCIERTAS = ("ID", "Solicitud (texto del nucleo)")


# ------------------------------------------------------------------ modelo de datos

@dataclass(frozen=True)
class Fila:
    celdas: tuple[str, ...]
    lineas: tuple[str, ...]  # "campo: valor" para el panel, saneadas y de una sola linea
    id: int | None = None    # solo en las filas de `revisar` (ID de una solicitud incierta)

    @property
    def texto(self) -> str:
        return "\n".join(self.lineas)  # los saltos de linea son nuestros: el contenido no los lleva


@dataclass(frozen=True)
class Resultado:
    accion: str
    nivel: str
    codigo: int
    significado: str
    resumen: tuple[str, ...] = ()
    titulos: tuple[str, ...] = ()
    filas: tuple[Fila, ...] = ()

    @property
    def mensaje(self) -> str:
        """Linea de estado: nivel, accion, codigo de salida y significado (siempre los cuatro)."""
        return sanear(f"{ETIQUETAS[self.nivel]} - {self.accion}: codigo de salida {self.codigo} = {self.significado}",
                      MAX_MENSAJE)

    @property
    def texto(self) -> str:
        cabecera = f"Codigo de salida: {self.codigo} = {self.significado}"
        return "\n".join((cabecera, *self.resumen))


@dataclass(frozen=True)
class Peticion:
    """Lo que la vista debe confirmar con el usuario antes de que el modelo ejecute nada."""
    accion: str
    lineas: tuple[str, ...]
    id: int | None = None


# ------------------------------------------------------------------ texto no confiable

def _limpio(texto, token: str = "", limite: int = MAX_MENSAJE) -> str:
    t = str(texto)
    if token:
        t = t.replace(token, "***")
    return sanear(t[:MAX_ENTRADA], limite)


def _num(valor) -> str:
    return _txt(valor, 12) if isinstance(valor, int) and not isinstance(valor, bool) else "?"


def _lineas_stderr(error, token: str = "") -> tuple[str, ...]:
    if not isinstance(error, str):
        return ()
    salida = []
    for linea in error.splitlines()[:MAX_LINEAS_ERROR]:
        s = _limpio(linea, token, 200)
        if s:
            salida.append(s)
    return tuple(salida)


def _codigo(codigo) -> int:
    return codigo if isinstance(codigo, int) and not isinstance(codigo, bool) else -1


def _error(accion: str, codigo, motivo: str, resumen: tuple[str, ...] = ()) -> Resultado:
    return Resultado(accion, NIVEL_ERROR, _codigo(codigo), sanear(motivo, MAX_MENSAJE), resumen)


def _error_nucleo(accion: str, codigo, error, token: str = "") -> Resultado:
    """Codigo no aceptado para la accion: el mensaje del nucleo (saneado, sin el token) o el aviso de codigo raro."""
    msg = _limpio(error, token) if isinstance(error, str) else ""
    base = "error del nucleo" if codigo == 1 else "codigo no documentado"
    return _error(accion, codigo, f"{base}: {msg}" if msg else base)


def _salida_texto(salida) -> str | None:
    return salida if isinstance(salida, str) and len(salida) <= MAX_SALIDA else None


# ------------------------------------------------------------------ scan

def _contradiccion_scan(codigo: int, sevs: list, errores: list, auditado: bool) -> str | None:
    """Comprueba el codigo contra el contenido con la misma prioridad del CLI (critico > auditoria > errores >
    sospechoso). Devuelve el motivo si no encajan."""
    critico, sospechoso = "critico" in sevs, "sospechoso" in sevs
    if codigo == 0 and (critico or sospechoso or errores or not auditado):
        return "el codigo 0 contradice el contenido"
    if codigo == 2 and (critico or errores or not auditado):
        return "el codigo 2 contradice el contenido"
    if codigo == 3 and not critico:
        return "el codigo 3 sin ningun hallazgo critico"
    if codigo == 4 and (critico or not errores or not auditado):
        return "el codigo 4 contradice el contenido"
    if codigo == 6 and (critico or auditado):
        return "el codigo 6 contradice el contenido"
    return None


def interpretar_scan(codigo, salida, error, token: str = "") -> Resultado:
    """Codigo de salida + JSON de `scan --json` -> resultado. 0, 2, 3, 4 y 6 son resultados, no errores. Todo lo
    demas (1, desconocidos, salida vacia, no JSON, contradictoria) es ERROR: nunca se da por limpio."""
    if codigo not in CODIGOS_SCAN or isinstance(codigo, bool):
        return _error_nucleo("scan", codigo, error, token)
    nivel, significado = CODIGOS_SCAN[codigo]

    def malo(motivo: str) -> Resultado:
        return _error("scan", codigo, f"respuesta no valida ({motivo}); el codigo {codigo} significa: {significado}")

    texto = _salida_texto(salida)
    datos = _json_unico(texto) if texto is not None else None
    if not isinstance(datos, dict):
        return malo("la salida no es un documento JSON")
    hallazgos, errores, auditado = datos.get("hallazgos"), datos.get("errores"), datos.get("auditado")
    cod_json = datos.get("codigo_salida")
    if not (isinstance(hallazgos, list) and isinstance(errores, list) and isinstance(auditado, bool)):
        return malo("faltan campos")
    if type(cod_json) is not int or cod_json != codigo:
        return malo("el codigo del documento no coincide")
    sevs = [h.get("severidad") for h in hallazgos if isinstance(h, dict)]
    contradiccion = _contradiccion_scan(codigo, sevs, errores, auditado)
    if contradiccion:
        return malo(contradiccion)

    filas = []
    for h in hallazgos[:MAX_FILAS]:
        if not isinstance(h, dict):
            filas.append(Fila(("?", "?", "entrada no valida", "-"), ("entrada no valida",)))
            continue
        a = h.get("autorizado")
        aut = f"#{a}" if _id_valido(a) else ("-" if a is None else _txt(a, 20))
        sev, regla = _txt(h.get("severidad"), 20), _txt(h.get("regla"), 64)
        filas.append(Fila((sev, regla, _txt(h.get("detalle"), MAX_CELDA), aut),
                          (f"severidad: {sev}", f"regla: {regla}", f"detalle: {_txt(h.get('detalle'), MAX_DETALLE)}",
                           f"huella: {_txt(h.get('huella'), 200)}",
                           f"autorizado: {'solicitud ' + aut if aut != '-' else 'no'}")))
    cuenta = {s: sevs.count(s) for s in ("critico", "sospechoso", "normal")}
    otros = len(hallazgos) - sum(cuenta.values())
    resumen = [f"Hallazgos: {len(hallazgos)} (criticos {cuenta['critico']}, sospechosos {cuenta['sospechoso']}, "
               f"normales {cuenta['normal']}, otros {otros})"]
    if len(hallazgos) > MAX_FILAS:
        resumen.append(f"Se muestran los primeros {MAX_FILAS} hallazgos")
    resumen.append("Auditoria: " + ("registrada" if auditado else "NO registrada (no se pudo escribir el log)"))
    resumen.append(f"Errores de lectura: {len(errores)}")
    resumen += [f"  - {_txt(e, 200)}" for e in errores[:20]]
    rec = datos.get("reconciliada")
    if isinstance(rec, dict):
        ids = rec.get("solicitudes")
        ids_t = ", ".join(f"#{i}" for i in ids[:50] if _id_valido(i)) if isinstance(ids, list) else "?"
        resumen.append(f"Baseline reconciliada por las solicitudes {ids_t or '-'}: {_txt(rec.get('claves'), 300)}")
    elif rec is not None:
        resumen.append("Reconciliacion: dato no valido")
    cua = datos.get("cuarentena")
    if isinstance(cua, dict):
        resumen.append(f"Cuarentena: suspendidos {_num(cua.get('suspendidos'))}, fallidos {_num(cua.get('fallidos'))},"
                       f" sin auditar {_num(cua.get('sin_auditar'))}, sobre el tope {_num(cua.get('sobre_el_tope'))}")
    elif cua is None:
        resumen.append("Cuarentena: desactivada")
    else:
        resumen.append("Cuarentena: dato no valido")
    avisos = _lineas_stderr(error, token)
    if avisos:
        resumen.append("Avisos del nucleo:")
        resumen += [f"  {a}" for a in avisos]
    return Resultado("scan", nivel, codigo, significado, tuple(resumen), TITULOS_SCAN, tuple(filas))


# ------------------------------------------------------------------ show

def validar_limite(valor) -> int:
    """Limite de `show hallazgos`: entero de 1 a 1000 (texto de digitos ASCII o entero). Si no, EntradaInvalida."""
    if isinstance(valor, bool):
        raise EntradaInvalida("Limite: valor no valido")
    if isinstance(valor, int):
        valor = str(valor)
    if not isinstance(valor, str):
        raise EntradaInvalida("Limite: valor no valido")
    v = valor.strip(" ")
    if not (v.isascii() and v.isdigit() and len(v) <= 6 and LIMITE_MIN <= int(v) <= LIMITE_MAX):
        raise EntradaInvalida(f"Limite: entero entre {LIMITE_MIN} y {LIMITE_MAX}")
    return int(v)


def _filas_baseline(datos: dict) -> list[Fila]:
    filas = []

    def lista(clave):
        v = datos.get(clave)
        return [e for e in v if isinstance(e, dict)] if isinstance(v, list) else []

    for u in lista("lista_usuarios"):
        n = _txt(u.get("nombre"), 64)
        d = (f"uid={_txt(u.get('uid'), 12)} gid={_txt(u.get('gid'), 12)} home={_txt(u.get('home'), 100)} "
             f"shell={_txt(u.get('shell'), 100)}")
        filas.append(Fila(("usuario", n, sanear(d, MAX_CELDA)), ("tipo: usuario",f"nombre: {n}", f"datos: {d}")))
    for g in lista("lista_grupos"):
        n = _txt(g.get("nombre"), 64)
        m = g.get("miembros")
        miembros = ",".join(_txt(x, 64) for x in m[:50]) if isinstance(m, list) else "-"
        d = f"gid={_txt(g.get('gid'), 12)} miembros={miembros or '-'}"
        filas.append(Fila(("grupo", n, sanear(d, MAX_CELDA)), ("tipo: grupo", f"nombre: {n}", f"datos: {sanear(d, 600)}")))
    for r in lista("lista_reglas_sudoers"):
        n = _txt(r.get("fichero"), 200)
        d = f"nopasswd={_txt(r.get('nopasswd'), 8)} all={_txt(r.get('all'), 8)} regla={_txt(r.get('regla'), 500)}"
        filas.append(Fila(("sudoers", n, sanear(d, MAX_CELDA)), ("tipo: sudoers", f"fichero: {n}", f"datos: {d}")))
    for p in lista("lista_procesos"):
        n = _txt(p.get("nombre"), 64)
        d = f"pid={_txt(p.get('pid'), 12)} usuario={_txt(p.get('usuario'), 64)} exe={_txt(p.get('exe'), 200)}"
        filas.append(Fila(("proceso", n, sanear(d, MAX_CELDA)), ("tipo: proceso", f"nombre: {n}", f"datos: {d}")))
    return filas


def interpretar_show_baseline(codigo, salida, error, token: str = "") -> Resultado:
    if codigo != 0 or isinstance(codigo, bool):
        return _error_nucleo("baseline", codigo, error, token)
    texto = _salida_texto(salida)
    datos = _json_unico(texto) if texto is not None else None
    totales = ("usuarios", "grupos", "reglas_sudoers", "procesos")
    if (not isinstance(datos, dict) or datos.get("que") != "baseline"
            or any(not isinstance(datos.get(k), int) or isinstance(datos.get(k), bool) for k in totales)):
        return _error("baseline", codigo, "respuesta no valida: no se puede mostrar la baseline")
    todas = _filas_baseline(datos)
    resumen = [f"Usuarios: {_num(datos['usuarios'])}", f"Grupos: {_num(datos['grupos'])}",
               f"Reglas sudoers: {_num(datos['reglas_sudoers'])}", f"Procesos: {_num(datos['procesos'])}",
               f"Permisos /etc/shadow: {_txt(datos.get('permisos_shadow'), 40)}"]
    if datos.get("truncado") is True:
        resumen.append(f"El nucleo ha cortado las listas a {_num(datos.get('tope_lista'))} elementos cada una")
    if len(todas) > MAX_FILAS:
        resumen.append(f"Se muestran las primeras {MAX_FILAS} filas de {len(todas)}")
    return Resultado("baseline", NIVEL_OK, 0, "baseline mostrada (solo lectura)", tuple(resumen), TITULOS_BASELINE,
                     tuple(todas[:MAX_FILAS]))


def interpretar_show_hallazgos(codigo, salida, error, limite: int = LIMITE_DEFECTO, token: str = "") -> Resultado:
    if codigo != 0 or isinstance(codigo, bool):
        return _error_nucleo("hallazgos", codigo, error, token)
    texto = _salida_texto(salida)
    datos = _json_unico(texto) if texto is not None else None
    if not isinstance(datos, dict) or datos.get("que") != "hallazgos" or not isinstance(datos.get("hallazgos"), list):
        return _error("hallazgos", codigo, "respuesta no valida: no se pueden mostrar los hallazgos")
    tope = min(MAX_FILAS, limite if isinstance(limite, int) and not isinstance(limite, bool) else LIMITE_DEFECTO)
    filas = []
    for h in datos["hallazgos"]:
        if len(filas) >= tope:
            break
        if not isinstance(h, dict):
            continue
        id_ = f"#{h['id']}" if _id_valido(h.get("id")) else "?"
        sev, regla = _txt(h.get("severidad"), 20), _txt(h.get("regla"), 64)
        filas.append(Fila((id_, sev, regla, _txt(h.get("detalle"), MAX_CELDA)),
                          (f"id: {id_}", f"severidad: {sev}", f"regla: {regla}",
                           f"detalle: {_txt(h.get('detalle'), MAX_DETALLE)}", f"huella: {_txt(h.get('huella'), 200)}")))
    resumen = (f"Hallazgos mostrados: {len(filas)} (los mas recientes primero)" if filas
               else "Sin hallazgos registrados.",)
    return Resultado("hallazgos", NIVEL_OK, 0, "hallazgos mostrados (solo lectura)", resumen, TITULOS_HALLAZGOS,
                     tuple(filas))


# ------------------------------------------------------------------ init-baseline, resolver, revisar

def palabra_correcta(palabra) -> bool:
    """Exactamente BASELINE: sin quitar espacios ni cambiar mayusculas."""
    return isinstance(palabra, str) and palabra == PALABRA_BASELINE


def interpretar_init_baseline(codigo, salida, error, token: str = "") -> Resultado:
    if codigo not in CODIGOS_INIT_BASELINE or isinstance(codigo, bool):
        return _error_nucleo("init-baseline", codigo, error, token)
    nivel, significado = CODIGOS_INIT_BASELINE[codigo]
    texto = _salida_texto(salida)
    lineas = [x for x in texto.splitlines() if x.strip()] if texto is not None else []
    m = RE_BASELINE_GUARDADA.fullmatch(lineas[0]) if len(lineas) == 1 else None
    if m is None:
        return _error("init-baseline", codigo, "respuesta no valida: no consta que la baseline se haya guardado")
    if codigo == 0 and isinstance(error, str) and "Baseline incompleta" in error:
        return _error("init-baseline", codigo, "respuesta contradictoria: codigo 0 con baseline incompleta")
    resumen = [f"Baseline {m.group(1)} guardada", f"Base de datos: {_limpio(m.group(2), token, 200)}"]
    avisos = _lineas_stderr(error, token)
    if avisos:
        resumen.append("Avisos del nucleo:")
        resumen += [f"  {a}" for a in avisos]
    return Resultado("init-baseline", nivel, codigo, significado, tuple(resumen))


def interpretar_resolver(codigo, salida, error, id_: int, ejecutada: bool, token: str = "") -> Resultado:
    if codigo != 0 or isinstance(codigo, bool):
        return _error_nucleo("resolver", codigo, error, token)
    texto = _salida_texto(salida)
    lineas = [x for x in texto.splitlines() if x.strip()] if texto is not None else []
    m = RE_RESUELTA.fullmatch(lineas[0].strip()) if len(lineas) == 1 else None
    esperado = "ejecutada" if ejecutada else "fallida"
    if m is None or int(m.group(1)) != id_ or m.group(2) != esperado:
        return _error("resolver", codigo, "respuesta no valida o contradictoria: no consta que la solicitud se "
                                          "haya resuelto como se pidio")
    return Resultado("resolver", NIVEL_OK, 0, f"solicitud #{id_} resuelta como {esperado}",
                     (f"Solicitud #{id_} resuelta como {esperado}.",))


def interpretar_revisar(codigo, salida, error, token: str = "") -> Resultado:
    if codigo != 0 or isinstance(codigo, bool):
        return _error_nucleo("revisar", codigo, error, token)
    texto = _salida_texto(salida)
    lineas = [x.strip() for x in texto.splitlines() if x.strip()] if texto is not None else []
    m = RE_PASADAS.fullmatch(lineas[0]) if lineas else None
    resto = lineas[1:]
    sin = TEXTO_SIN_INCIERTAS in resto
    cabecera = any(x.startswith(TEXTO_CABECERA_INCIERTAS) for x in resto)
    filas = []
    for x in resto:
        f = RE_FILA_INCIERTA.fullmatch(x)
        if f:
            id_, txt = int(f.group(1)), _limpio(f.group(2), "", 300)
            filas.append(Fila((f"#{id_}", txt), (f"id: {id_}", f"solicitud: {_limpio(f.group(2), '', MAX_DETALLE)}"),
                              id_))
    if m is None or sin == cabecera or (sin and filas):
        return _error("revisar", codigo, "respuesta no valida: salida no reconocida del nucleo")
    pasadas = int(m.group(1))
    nivel = NIVEL_ATENCION if (pasadas or filas) else NIVEL_OK
    significado = f"revision hecha: {pasadas} pasada(s) a incierta, {len(filas)} incierta(s) pendiente(s) de resolver"
    resumen = [f"Pasadas a incierta ahora: {pasadas}",
               TEXTO_SIN_INCIERTAS if sin else f"Inciertas pendientes de resolver: {len(filas)}"]
    if len(filas) > MAX_FILAS:
        resumen.append(f"Se muestran las primeras {MAX_FILAS}")
    if filas:
        resumen.append("Elige una fila (rellena el ID) y pulsa Resolver...")
    return Resultado("revisar", nivel, 0, significado, tuple(resumen), TITULOS_INCIERTAS, tuple(filas[:MAX_FILAS]))


# ------------------------------------------------------------------ acciones (se ejecutan en el hilo de trabajo)

def accion_scan() -> Callable:
    def accion(cliente, token):
        codigo, salida, error = cliente.ejecutar("scan", ("--json",), token, timeout=TIMEOUT_SCAN)
        return interpretar_scan(codigo, salida, error, token)
    return accion


def accion_show_baseline() -> Callable:
    def accion(cliente, token):
        codigo, salida, error = cliente.ejecutar("show", ("baseline", "--json"), token, timeout=TIMEOUT_SHOW)
        return interpretar_show_baseline(codigo, salida, error, token)
    return accion


def accion_show_hallazgos(limite=LIMITE_DEFECTO) -> Callable:
    lim = validar_limite(limite)

    def accion(cliente, token):
        codigo, salida, error = cliente.ejecutar("show", ("hallazgos", "--json", "--limite", str(lim)), token,
                                                 timeout=TIMEOUT_SHOW)
        return interpretar_show_hallazgos(codigo, salida, error, lim, token)
    return accion


def accion_init_baseline() -> Callable:
    def accion(cliente, token):
        codigo, salida, error = cliente.ejecutar("init-baseline", (), token, timeout=TIMEOUT_INIT_BASELINE)
        return interpretar_init_baseline(codigo, salida, error, token)
    return accion


def accion_resolver(id_, ejecutada) -> Callable:
    ident = validar_id(id_)
    if not isinstance(ejecutada, bool):
        raise EntradaInvalida("indica si se ejecuto o no")
    bandera = "--ejecutada" if ejecutada else "--no-ejecutada"

    def accion(cliente, token):
        codigo, salida, error = cliente.ejecutar("resolver", (str(ident), bandera), token, timeout=TIMEOUT_RESOLVER)
        return interpretar_resolver(codigo, salida, error, ident, ejecutada, token)
    return accion


def accion_revisar() -> Callable:
    def accion(cliente, token):
        codigo, salida, error = cliente.ejecutar("revisar", (), token, timeout=TIMEOUT_REVISAR)
        return interpretar_revisar(codigo, salida, error, token)
    return accion


# ------------------------------------------------------------------ modelo con estado (sin Tk)

LINEAS_INIT_BASELINE = (
    "Inicializar baseline crea o reinicia la linea base de integridad: el estado actual del sistema pasara a ser la "
    "referencia contra la que compara scan, y cualquier desviacion que exista ahora quedara aceptada como normal.",
    "Hazlo solo si el sistema esta en un estado que das por bueno.")
LINEAS_REVISAR = (
    "Revisar pasa a 'incierta' las solicitudes que llevan en ejecucion mas tiempo del plazo configurado (pueden haber "
    "dejado estado parcial), lo audita y despues lista las inciertas.",)


class ModeloSistema:
    """Estado de la pestana. `ejecutar_accion` es Aplicacion.ejecutar_accion; `al_cambiar()` avisa a la vista
    (siempre en el hilo de Tk) y `pedir(peticion)` le pide abrir un dialogo de confirmacion. Una sola llamada a la
    vez. Nada se ejecuta al abrir la pestana."""

    def __init__(self, ejecutar_accion: Callable, al_cambiar: Callable[[], None] = lambda: None,
                 pedir: Callable[[Peticion], None] = lambda p: None):
        self._ejecutar = ejecutar_accion
        self._al_cambiar = al_cambiar
        self.pedir = pedir
        self.resultado: Resultado | None = None
        self.seleccion: int | None = None  # indice en resultado.filas
        self.mensaje = ""
        self.ocupado = False
        self.externo = False
        self.activo = True
        self._paso_baseline = 0   # 0 nada, 1 primer dialogo abierto, 2 primera confirmacion dada
        self._resolviendo = None  # Detalle de la solicitud incierta que se va a resolver (ya consultada)

    def __repr__(self) -> str:
        n = len(self.resultado.filas) if self.resultado else 0
        return f"ModeloSistema(filas={n})"

    __str__ = __repr__

    # -------------------------------------------------------------- consultas

    def botones_activos(self) -> bool:
        return self.activo and not (self.ocupado or self.externo)

    def titulos(self) -> tuple[str, ...]:
        return self.resultado.titulos if self.resultado else ()

    def filas(self) -> tuple[Fila, ...]:
        return self.resultado.filas if self.resultado else ()

    def texto_detalle(self) -> str:
        filas = self.filas()
        if self.seleccion is not None and 0 <= self.seleccion < len(filas):
            return filas[self.seleccion].texto
        return self.resultado.texto if self.resultado else ""

    def id_seleccionado(self) -> int | None:
        filas = self.filas()
        if self.seleccion is not None and 0 <= self.seleccion < len(filas):
            return filas[self.seleccion].id
        return None

    def seleccionar(self, indice: int | None) -> None:
        if indice is not None and not (isinstance(indice, int) and not isinstance(indice, bool)
                                       and 0 <= indice < len(self.filas())):
            indice = None
        self.seleccion = indice
        self._cambio()

    # -------------------------------------------------------------- lanzamiento

    def _cambio(self) -> None:
        if self.activo:
            self._al_cambiar()

    def _lanzar(self, accion: Callable, fin: Callable, aviso: str = "") -> bool:
        if not self.botones_activos():
            return False
        self.ocupado = True  # antes de lanzar: un ejecutor sincrono (tests) llama al callback dentro
        if aviso:
            self.mensaje = aviso
            self._cambio()

        def al_terminar(t) -> None:
            self.ocupado = False
            if t.pantalla != PRINCIPAL:  # login o restringida: la vista ya no existe
                self.activo = False
                self._paso_baseline, self._resolviendo = 0, None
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

    def scan(self) -> bool:
        return self._lanzar(accion_scan(), self._fin_resultado,
                            "Ejecutando scan... puede tardar varios minutos (maximo 10)")

    def ver_baseline(self) -> bool:
        return self._lanzar(accion_show_baseline(), self._fin_resultado)

    def ver_hallazgos(self, limite=LIMITE_DEFECTO) -> bool:
        try:
            accion = accion_show_hallazgos(limite)
        except EntradaInvalida as e:
            self.mensaje = sanear(str(e), MAX_MENSAJE)
            self._cambio()
            return False
        return self._lanzar(accion, self._fin_resultado)

    # init-baseline: dos confirmaciones (dialogo con explicacion y dialogo con la palabra BASELINE)

    def iniciar_init_baseline(self) -> tuple[str, ...]:
        """Abre el flujo: devuelve las lineas del primer dialogo (vacio si no se puede ahora)."""
        self._paso_baseline = 0
        if not self.botones_activos():
            return ()
        self._paso_baseline = 1
        return LINEAS_INIT_BASELINE

    def primera_confirmacion(self, confirmado) -> bool:
        ok = confirmado is True and self._paso_baseline == 1 and self.botones_activos()
        self._paso_baseline = 2 if ok else 0
        return ok

    def cancelar_init_baseline(self) -> None:
        self._paso_baseline = 0

    def init_baseline(self, palabra) -> bool:
        """Solo tras las dos confirmaciones: la primera y la palabra exacta BASELINE. Siempre consume el flujo."""
        paso, self._paso_baseline = self._paso_baseline, 0
        if paso != 2 or not self.botones_activos():
            return False
        if not palabra_correcta(palabra):
            self.mensaje = "Palabra de confirmacion incorrecta: no se ha hecho nada"
            self._cambio()
            return False
        return self._lanzar(accion_init_baseline(), self._fin_resultado,
                            "Inicializando baseline... puede tardar un momento")

    # revisar

    def lineas_revisar(self) -> tuple[str, ...]:
        return LINEAS_REVISAR if self.botones_activos() else ()

    def revisar(self, confirmado) -> bool:
        if confirmado is not True:
            return False
        return self._lanzar(accion_revisar(), self._fin_resultado)

    # resolver: primero se consulta la solicitud (ver, solo lectura) y se comprueba que esta incierta

    def preparar_resolver(self, id_texto) -> bool:
        self._resolviendo = None
        try:
            accion = accion_ver(validar_id(id_texto.strip(" ") if isinstance(id_texto, str) else id_texto))
        except EntradaInvalida as e:
            self.mensaje = sanear(str(e), MAX_MENSAJE)
            self._cambio()
            return False
        return self._lanzar(accion, self._fin_ver_resolver)

    def cancelar_resolver(self) -> None:
        self._resolviendo = None

    def resolver(self, confirmado, ejecutada) -> bool:
        """Solo con confirmado True, con la solicitud ya consultada (incierta) y con una eleccion explicita."""
        d, self._resolviendo = self._resolviendo, None
        if confirmado is not True or d is None or not isinstance(ejecutada, bool) or not self.botones_activos():
            return False
        return self._lanzar(accion_resolver(d.id, ejecutada), self._fin_resultado)

    # -------------------------------------------------------------- resultados

    def _fin_resultado(self, t) -> None:
        if not t.exito or not isinstance(t.valor, Resultado):
            msg = sanear(t.mensaje, MAX_MENSAJE) or "no se pudo completar la operacion"
            if "a tiempo" in msg:
                msg += " (no se sabe si la operacion llego a completarse)"
            self.mensaje = f"ERROR: {msg}"
            return
        self.resultado, self.seleccion = t.valor, None
        self.mensaje = t.valor.mensaje

    def _fin_ver_resolver(self, t) -> None:
        d = t.valor if t.exito else None
        if not isinstance(d, Detalle):
            self.mensaje = f"ERROR: {sanear(t.mensaje, MAX_MENSAJE) or 'no se pudo consultar la solicitud'}"
            return
        if d.estado != "incierta":
            self.mensaje = (f"La solicitud #{d.id} esta en estado '{d.estado}', no 'incierta': no se puede resolver")
            return
        self._resolviendo = d
        self.mensaje = f"Solicitud #{d.id} incierta: confirma el resultado"
        self.pedir(Peticion("resolver", (
            f"Solicitud #{d.id} ({d.tipo}), solicitante {d.solicitante}", f"Comando: {d.descripcion}",
            d.lineas[-1], "Comprueba a mano si el comando llego a ejecutarse y elige el resultado real."), d.id))
