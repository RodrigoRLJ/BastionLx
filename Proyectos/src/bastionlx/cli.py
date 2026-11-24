"""CLI de bastionlx: forense (Fases 1-2) y bastionado activo (Fase 3).

Zona sin privilegios: solicitar, estado. Zona de administracion (ZONA_ADMIN): exige admin (bastionado.roles)
antes de hacer nada; si no, mensaje, codigo 1 y registro del intento. Despues, la puerta unica de sesion
(bastionado.autenticador): todo lo que no es solicitar, estado, login ni un comando de root directo exige
sesion, y lo que no esta clasificado se niega. Rutas fijas (bastionlx.rutas).
"""
import argparse
import os
import re
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone

from bastionlx import config, rutas, salida
from bastionlx.alertas import auditlog
from bastionlx.alertas.base import seleccionar
from bastionlx.alertas.email import NotificadorEmail
from bastionlx.alertas.syslog import NotificadorSyslog
from bastionlx.baseline import store
from bastionlx.bastionado import (aprobacion, auth_cmd, autenticador, buzon, catalogo, cuarentena, efectos, ejecutor,
                                  intentos, roles)
from bastionlx.bastionado.solicitudes import Solicitudes
from bastionlx.collectors import procesos, sudoers, usuarios
from bastionlx.rules import motor

# Codigos de salida (prioridad 1 > 3 > 6 > 4 > 2 > 0); 1 = error de uso
SALIDA_SOSPECHOSO = 2
SALIDA_CRITICO = 3
SALIDA_INCOMPLETA = 4
SALIDA_AUDITORIA_ROTA = 5  # solo verificar-auditoria
SALIDA_AUDITORIA_FALLIDA = 6  # solo scan: no se pudo escribir el log de auditoria
SALIDA_FALLIDA = ejecutor.SALIDA_FALLIDA  # 7, solo aprobar: se ejecuto y termino con codigo distinto de 0
SALIDA_INCIERTA = ejecutor.SALIDA_INCIERTA  # 8, solo aprobar: timeout o fallo durante la ejecucion

ZONA_ADMIN = ("init-baseline", "scan", "show", "verificar-auditoria", "pendientes",
              "ver", "aprobar", "rechazar", "resolver", "revisar", "liberar", "terminar", "auditoria")
ZONA_AUTH = ("login", "logout", "sesion", "cambiar-clave", "totp-reiniciar")  # admin con sudo (4.4); login no exige sesion
SIN_PRIVILEGIOS = ("estado",)  # (y solicitar, que main atiende antes del parser) empleados, sin roles ni sesion
ZONA_ROOT =("admin-alta", "admin-reset", "admin-desbloquear", "admin-estado")  # solo root directo
REGLA_INTENTO = "INTENTO-NO-AUTORIZADO"
REGLA_AUTORIZADO = "AUTORIZADO"
REGLA_RECONCILIADA = "BASELINE-RECONCILIADA"

# auditoria: limites del filtro y del texto
LIMITE_AUDITORIA_DEFECTO, LIMITE_AUDITORIA_MIN, LIMITE_AUDITORIA_MAX = 100, 1, 1000
MAX_DETALLE_AUDITORIA = 200  # el detalle de la salida de texto se sanea y se recorta a esto (en --json va entero)
MAX_REGLA_AUDITORIA = 64
TOPE_SHOW_JSON = 500  # elementos de cada lista de 'show baseline --json' (los totales son siempre los reales)
MAX_TEXTO_SHOW_JSON = 500  # y caracteres de cada campo de texto largo (reglas sudoers)
RE_REGLA_EVENTO = re.compile(r"[A-Z][A-Z0-9_]*(?:-[A-Z0-9_]+)*", re.ASCII)
RE_FECHA_ISO = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2})?", re.ASCII)


def _recolectar() -> dict:
    """Ejecuta los tres collectors y devuelve el estado actual."""
    return {
        "usuarios": usuarios.recolectar(),
        "sudoers": sudoers.recolectar(),
        "procesos": procesos.recolectar(),
    }


def _errores(estado: dict) -> list[str]:
    """Fuentes que algun collector no pudo leer."""
    return [e for parte in estado.values() for e in parte.get("errores", [])]


def _avisar_errores(errores: list[str]) -> None:
    for e in errores:
        print(f"Aviso: {e}", file=sys.stderr)


def _crear_syslog(cfg: config.Config) -> NotificadorSyslog | None:
    try:
        return NotificadorSyslog(cfg.syslog_direccion)
    except Exception as e:
        print(f"Aviso: syslog no disponible: {e}", file=sys.stderr)
        return None


def _crear_notificadores(cfg: config.Config, syslog: NotificadorSyslog | None) -> list[tuple[str, object]]:
    """Notificadores activos segun la configuracion."""
    activos = []
    if cfg.alerta_syslog and syslog is not None:
        activos.append(("syslog", syslog))
    if cfg.alerta_email:
        activos.append(("email", NotificadorEmail()))
    return activos


def _entrada_autorizado(h: dict) -> dict:
    """Entrada del log para un hallazgo autorizado por una solicitud (severidad normal: no se notifica)."""
    return {"severidad": motor.NORMAL, "regla": REGLA_AUTORIZADO, "huella": f"{REGLA_AUTORIZADO}:{h['autorizado']}:{h['huella']}",
            "detalle": f"autorizado: #{h['autorizado']}: {h['regla']}: {h['detalle']}"}


def _alertar(con, hallazgos: list[dict], cfg: config.Config, extra_auditoria: list[dict] = ()) -> bool:
    """Notifica y audita los hallazgos seleccionados; `extra_auditoria` (autorizados, reconciliacion) solo se
    audita. Devuelve False si no se pudo escribir el log de auditoria; un fallo de notificador no altera el
    codigo de salida."""
    seleccionados = seleccionar(hallazgos, store.huellas_vistas(con))
    a_auditar = seleccionados + list(extra_auditoria)
    if not a_auditar:
        return True
    syslog = _crear_syslog(cfg)
    auditado = True
    try:  # la auditoria se escribe siempre, antes y con independencia de los notificadores
        log = auditlog.LogAuditoria(rutas.LOG, ancla=syslog.anclar if syslog else None)
        for h in a_auditar:
            log.registrar(h)
    except Exception as e:
        auditado = False
        print(f"Aviso: no se pudo escribir el log de auditoria {rutas.LOG}: {e}", file=sys.stderr)
    entregado = False
    for nombre, notificador in (_crear_notificadores(cfg, syslog) if seleccionados else []):
        try:
            notificador.enviar_lote(seleccionados)
            entregado = True
        except Exception as e:
            print(f"Aviso: el notificador {nombre} fallo: {e}", file=sys.stderr)
    if entregado:
        store.registrar_vistas(con, [h["huella"] for h in seleccionados if h["severidad"] == motor.SOSPECHOSO])
    return auditado


def _entorno_roles() -> roles.EntornoRoles:
    """Uid, entorno y pwd/grp reales; los tests lo sustituyen."""
    return roles.entorno_real()


def _limite_intentos() -> intentos.LimiteIntentos:
    """Limite de INTENTO-NO-AUTORIZADO en el log (uno por uid cada 5 minutos); los tests inyectan el reloj."""
    return intentos.LimiteIntentos(rutas.DB)


def _clave_intento(q: dict) -> int:
    """El uid de quien lo intenta: el real o, si lanza root con sudo, el de SUDO_UID."""
    sudo_uid = q["sudo_uid"] or ""
    if q["uid"] == 0 and sudo_uid.isascii() and sudo_uid.isdigit():
        return int(sudo_uid)
    return q["uid"]


def _registrar_intento(cmd: str, motivo: str, cfg: config.Config, env: roles.EntornoRoles) -> None:
    """INTENTO-NO-AUTORIZADO en el log de auditoria (como mucho uno por uid cada 5 minutos) y siempre por
    syslog (los repetidos, con contador). Mejor esfuerzo: sin root el log no suele poder escribirse, y nada
    de esto debe impedir el mensaje ni el codigo 1."""
    q = roles.descripcion_llamante(env)
    marca = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    try:
        al_log, suprimidos = _limite_intentos().comprobar(_clave_intento(q))
    except Exception:
        al_log, suprimidos = True, 0
    if al_log:
        extra = f" ({suprimidos} intento(s) repetido(s) solo en syslog desde la entrada anterior)" if suprimidos else ""
    else:
        extra = f" (repetido n={suprimidos} en {intentos.INTERVALO.seconds // 60} minutos: solo syslog)"
    h = {
        "severidad": "sospechoso", "regla": REGLA_INTENTO, "huella": f"{REGLA_INTENTO}:{q['uid']}:{cmd}:{marca}",
        "detalle": buzon.sanear(
            f"'{cmd}' por uid {q['uid']} ({q['nombre']}), euid {q['euid']}, SUDO_UID {q['sudo_uid'] or '-'},"
            f" SUDO_USER {q['sudo_user'] or '-'}: {motivo}", 400) + extra,
    }
    syslog = _crear_syslog(cfg)
    if al_log:
        try:
            auditlog.LogAuditoria(rutas.LOG, ancla=syslog.anclar if syslog else None).registrar(h)
        except Exception:
            pass
    if syslog is not None:
        try:
            syslog.enviar(h)
        except Exception:
            pass


def _zona_admin(args) -> int:
    """Comprueba que quien lanza es admin y llama a args.fn(args, cfg, admin)."""
    env = _entorno_roles()
    try:
        cfg, error_cfg = config.cargar(), None
    except config.ConfigError as e:  # sin configuracion valida no hay grupo_admin: se niega
        cfg, error_cfg = None, e
    try:
        admin = roles.comprobar_admin(cfg.grupo_admin if cfg else None, env)
    except roles.NoAutorizado as e:
        print(f"Error: '{args.cmd}' es un comando de administracion y no estas autorizado: {e}.", file=sys.stderr)
        if error_cfg:
            print(f"Error de configuracion: {error_cfg}", file=sys.stderr)
        _registrar_intento(args.cmd, str(e), cfg or config.Config(), env)
        return 1
    if error_cfg:
        print(f"Error de configuracion: {error_cfg}", file=sys.stderr)
        return 1
    try:  # la puerta de sesion es lo primero tras comprobar_admin; cualquier fallo en ella niega
        permiso = _autenticador(cfg, env).exigir(args, admin)
    except KeyboardInterrupt:
        print("Cancelado.", file=sys.stderr)
        return 1
    except Exception:
        print(f"Error: {auth_cmd.MSG_GENERICO}", file=sys.stderr)
        return 1
    if not isinstance(permiso, autenticador.Permiso):  # None u otra cosa: se niega
        return 1
    args.puerta = permiso.sesion  # sesion ya validada (una sola vez por comando) para los comandos que la usan
    return args.fn(args, cfg, admin)


def _autenticador(cfg: config.Config, env: roles.EntornoRoles) -> autenticador.Autenticador:
    """La puerta real de sesion. Los tests la sustituyen por un autenticador permisivo (solo en conftest);
    no hay opcion, variable de entorno ni configuracion que la desactive."""
    return autenticador.AutenticadorSesion(lambda: _contexto_auth(cfg, env))


def _zona_root(args) -> int:
    """Comandos de arranque y recuperacion: solo root directo (roles.comprobar_root_directo). Sin sesion."""
    env = _entorno_roles()
    try:
        cfg, error_cfg = config.cargar(), None
    except config.ConfigError as e:
        cfg, error_cfg = None, e
    try:
        roles.comprobar_root_directo(env)
    except roles.NoAutorizado as e:
        print(f"Error: '{args.cmd}' solo se puede ejecutar desde una sesion de root directa: {e}.", file=sys.stderr)
        _registrar_intento(args.cmd, str(e), cfg or config.Config(), env)
        return 1
    if error_cfg:
        print(f"Error de configuracion: {error_cfg}", file=sys.stderr)
        return 1
    return args.fn(args, cfg, None)


def _reloj() -> float:
    """El reloj se lee una vez por comando y se inyecta hacia abajo; los tests lo sustituyen."""
    return time.time()


def _entrada() -> auth_cmd.Entrada:
    """getpass sobre /dev/tty y stdin (con plazo para el modo token); los tests inyectan una Entrada falsa."""
    return auth_cmd.EntradaToken()


def _uid_credenciales() -> int:
    """Dueno esperado del directorio y los ficheros de credenciales (root); los tests usan su uid."""
    return 0


def _contexto_auth(cfg: config.Config, env: roles.EntornoRoles) -> auth_cmd.Contexto:
    """Base, log (con ancla syslog), notificadores, entrada y reloj para los comandos de autenticacion."""
    syslog = _crear_syslog(cfg)
    log = auditlog.LogAuditoria(rutas.LOG, ancla=syslog.anclar if syslog else None)

    def notificar(hallazgos: list[dict]) -> None:
        for nombre, notificador in _crear_notificadores(cfg, syslog):
            try:
                notificador.enviar_lote(hallazgos)
            except Exception as e:
                print(f"Aviso: el notificador {nombre} fallo: {e}", file=sys.stderr)

    return auth_cmd.Contexto(con=store.abrir(rutas.DB), directorio=rutas.AUTH, uid_esperado=_uid_credenciales(),
                             log=log, notificar=notificar, entrada=_entrada(), reloj=_reloj, env=env,
                             grupo=cfg.grupo_admin)


def _auth(cfg: config.Config, ejecutar) -> int:
    """Abre el contexto, ejecuta el comando y cierra la base. Cualquier fallo da mensaje generico y codigo 1,
    sin traceback y sin datos (las capas inferiores ya traducen sus errores; esto es la red de seguridad)."""
    ctx = None
    try:
        ctx = _contexto_auth(cfg, _entorno_roles())
        return ejecutar(ctx)
    except KeyboardInterrupt:
        print("Cancelado.", file=sys.stderr)
        return 1
    except (sqlite3.Error, OSError, ValueError, TypeError):
        print(f"Error: {auth_cmd.MSG_GENERICO}", file=sys.stderr)
        return 1
    finally:
        if ctx is not None:
            try:
                ctx.con.close()
            except Exception:
                pass


def _login(args, cfg, admin) -> int:
    return _auth(cfg, lambda ctx: auth_cmd.login(ctx, admin, args.token))


def _logout(args, cfg, admin) -> int:
    return _auth(cfg, lambda ctx: auth_cmd.logout(ctx, admin, args.todas, args.token_stdin, getattr(args, "puerta", None)))


def _sesion(args, cfg, admin) -> int:
    return _auth(cfg, lambda ctx: auth_cmd.sesion(ctx, admin, args.token_stdin, getattr(args, "puerta", None),
                                                  args.json))


def _cambiar_clave(args, cfg, admin) -> int:
    return _auth(cfg, lambda ctx: auth_cmd.cambiar_clave(ctx, admin, getattr(args, "puerta", None), args.token_stdin))


def _totp_reiniciar(args, cfg, admin) -> int:
    return _auth(cfg, lambda ctx: auth_cmd.totp_reiniciar(ctx, admin, getattr(args, "puerta", None),
                                                          args.token_stdin))


def _admin_alta(args, cfg, admin) -> int:
    return _auth(cfg, lambda ctx: auth_cmd.admin_alta(ctx, args.usuario))


def _admin_reset(args, cfg, admin) -> int:
    return _auth(cfg, lambda ctx: auth_cmd.admin_reset(ctx, args.usuario))


def _admin_desbloquear(args, cfg, admin) -> int:
    return _auth(cfg, lambda ctx: auth_cmd.admin_desbloquear(ctx, args.usuario))


def _admin_estado(args, cfg, admin) -> int:
    return _auth(cfg, lambda ctx: auth_cmd.admin_estado(ctx, args.usuario))


def _solicitudes() -> Solicitudes:
    """Acceso a la base de solicitudes (efectos esperados); los tests inyectan el reloj."""
    return Solicitudes(rutas.DB)


def _init_baseline(args, cfg, admin) -> int:
    con = store.abrir(rutas.DB)
    estado = _recolectar()
    errores = _errores(estado)
    _avisar_errores(errores)
    snapshot_id = store.guardar_snapshot(con, "baseline", estado)
    print(f"Baseline {snapshot_id} guardada en {rutas.DB}")
    sol = _solicitudes()
    try:  # una baseline nueva ya contiene lo aprobado: los efectos pendientes dejan de ser necesarios
        for e in sol.efectos_vigentes():
            sol.consumir_efecto(e["id"])
    finally:
        sol.cerrar()
    if errores:
        detalle = "; ".join(errores)
        print(f"Baseline incompleta: no se pudo leer {detalle}", file=sys.stderr)
        return SALIDA_INCOMPLETA
    return 0


def _sistema_procesos() -> cuarentena.Sistema:
    """psutil, os.kill y reloj reales para la cuarentena; los tests lo sustituyen."""
    return cuarentena.Sistema()


def _contener(cfg: config.Config, procesos: list[dict], imprimir: bool = True) -> dict:
    """Cuarentena reactiva tras scan (solo con [cuarentena] activa = true). Devuelve el recuento; con
    imprimir=False (scan --json) no escribe el resumen en stdout."""
    dep = _dependencias(cfg)
    try:
        cuenta = cuarentena.contener_scan(dep, _sistema_procesos(), procesos, cfg, os.getpid())
    finally:
        dep.sol.cerrar()
    for aviso in dep.avisos:
        print(f"Aviso: {aviso}", file=sys.stderr)
    if imprimir and any(cuenta.values()):
        print(f"Cuarentena: {cuenta['suspendido']} suspendido(s), {cuenta['fallido']} fallido(s),"
              f" {cuenta['sin-auditar']} sin auditar, {cuenta['tope']} por encima del tope.")
    return cuenta


def _scan(args, cfg, admin) -> int:
    """Con --json, stdout es un unico documento (hallazgos, errores, reconciliacion, cuarentena, codigo_salida);
    los avisos siguen por stderr y el codigo de salida del proceso es el mismo que sin --json."""
    como_json = args.json
    con = store.abrir(rutas.DB)
    baseline = store.ultima_baseline(con)
    if baseline is None:
        print("No hay baseline: ejecuta 'init-baseline' primero.", file=sys.stderr)
        return 1
    estado = _recolectar()
    errores = _errores(estado)
    _avisar_errores(errores)
    sol = _solicitudes()
    try:
        vigentes = sol.efectos_vigentes()
        comp = motor.comparar_con_efectos(estado, baseline, cfg.grupo_admin, vigentes)
        hallazgos = comp.hallazgos
        for h in hallazgos:
            if "autorizado" in h:
                h["detalle"] += f" (autorizado: #{h['autorizado']})"
        snapshot_id = store.guardar_snapshot(con, "scan", estado)
        store.guardar_hallazgos(con, snapshot_id, hallazgos)
        for h in hallazgos:  # ya vienen ordenados por severidad
            if not como_json:
                print(f"[{h['severidad']}] {h['regla']}: {h['detalle']}")
        # lo autorizado se audita (no se notifica); la reconciliacion tambien
        extra = [_entrada_autorizado(h) for h in hallazgos if "autorizado" in h]
        reconciliada = None
        if comp.usados and estado["usuarios"].get("errores"):
            print("Aviso: lectura de usuarios incompleta: no se reconcilia la baseline ni se consumen efectos.",
                  file=sys.stderr)
        elif comp.usados:
            claves = efectos.claves_texto(comp.reconciliar)
            nuevo = store.guardar_snapshot(
                con, "baseline", efectos.reconciliar_baseline(baseline, estado, comp.reconciliar))
            for i in comp.usados:
                sol.consumir_efecto(i)
            ids = ", ".join(f"#{i}" for i in comp.usados)
            if not como_json:
                print(f"Baseline reconciliada parcialmente (solicitudes {ids}): {claves}")
            reconciliada = {"solicitudes": list(comp.usados), "claves": claves}
            extra.append({"severidad": motor.NORMAL, "regla": REGLA_RECONCILIADA,
                          "huella": f"{REGLA_RECONCILIADA}:{nuevo}:{ids}",
                          "detalle": f"baseline {nuevo} reconciliada por las solicitudes {ids}; claves: {claves}"})
    finally:
        sol.cerrar()
    auditado = _alertar(con, hallazgos, cfg, extra)
    cuenta = None
    if cfg.cuarentena_activa:  # no altera el codigo de salida
        cuenta = _contener(cfg, estado["procesos"].get("procesos", []), imprimir=not como_json)
    severidades = {h["severidad"] for h in hallazgos}
    if not como_json:
        if errores:
            print("Verificacion incompleta: " + "; ".join(errores))
        elif not hallazgos:
            print("Sin desviaciones.")
    if motor.CRITICO in severidades:  # el aviso de auditoria ya se imprimio por stderr en _alertar
        codigo = SALIDA_CRITICO
    elif not auditado:
        codigo = SALIDA_AUDITORIA_FALLIDA
    elif errores:
        codigo = SALIDA_INCOMPLETA
    elif motor.SOSPECHOSO in severidades:
        codigo = SALIDA_SOSPECHOSO
    else:
        codigo = 0
    if como_json:
        salida.emitir_json({
            "hallazgos": [{"regla": h["regla"], "severidad": h["severidad"], "detalle": h["detalle"],
                           "huella": h["huella"], "autorizado": h.get("autorizado")} for h in hallazgos],
            "errores": list(errores),
            "reconciliada": reconciliada,
            "cuarentena": None if cuenta is None else {
                "suspendidos": cuenta["suspendido"], "fallidos": cuenta["fallido"],
                "sin_auditar": cuenta["sin-auditar"], "sobre_el_tope": cuenta["tope"]},
            "auditado": auditado,
            "codigo_salida": codigo,
        })
    return codigo


def _tope(lista, campos: dict) -> list[dict]:
    """Hasta TOPE_SHOW_JSON elementos de `lista` con los campos de `campos` (nombre -> maximo de caracteres o
    None si no es texto largo). Nunca incluye lineas de comandos ni gecos: solo lo necesario para listar."""
    salida_ = []
    for e in lista[:TOPE_SHOW_JSON]:
        fila = {}
        for k, maximo in campos.items():
            v = e.get(k) if isinstance(e, dict) else None
            fila[k] = v[:maximo] if maximo and isinstance(v, str) else v
        salida_.append(fila)
    return salida_


def _show_baseline_json(baseline: dict) -> None:
    u, s, p = baseline.get("usuarios", {}), baseline.get("sudoers", {}), baseline.get("procesos", {})
    usuarios_, grupos_ = u.get("usuarios", []), u.get("grupos", [])
    reglas_, procesos_ = s.get("reglas", []), p.get("procesos", [])
    salida.emitir_json({
        "que": "baseline",
        "usuarios": len(usuarios_),
        "grupos": len(grupos_),
        "reglas_sudoers": len(reglas_),
        "procesos": len(procesos_),
        "permisos_shadow": u.get("shadow", {}).get("permisos", "desconocidos"),
        "tope_lista": TOPE_SHOW_JSON,
        "truncado": any(len(x) > TOPE_SHOW_JSON for x in (usuarios_, grupos_, reglas_, procesos_)),
        "lista_usuarios": _tope(usuarios_, {"nombre": 64, "uid": None, "gid": None, "home": 200, "shell": 200}),
        "lista_grupos": _tope(grupos_, {"nombre": 64, "gid": None, "miembros": None}),
        "lista_reglas_sudoers": _tope(reglas_, {"fichero": 200, "regla": MAX_TEXTO_SHOW_JSON,
                                                "nopasswd": None, "all": None}),
        "lista_procesos": _tope(procesos_, {"pid": None, "nombre": 64, "usuario": 64, "exe": 200}),
    })


def _show_baseline(con, como_json: bool = False) -> int:
    baseline = store.ultima_baseline(con)
    if baseline is None:
        print("No hay baseline: ejecuta 'init-baseline' primero.", file=sys.stderr)
        return 1
    if como_json:
        _show_baseline_json(baseline)
        return 0
    u, s, p = baseline.get("usuarios", {}), baseline.get("sudoers", {}), baseline.get("procesos", {})
    print(f"Usuarios: {len(u.get('usuarios', []))}")
    print(f"Grupos: {len(u.get('grupos', []))}")
    print(f"Reglas sudoers: {len(s.get('reglas', []))}")
    print(f"Procesos: {len(p.get('procesos', []))}")
    shadow = u.get("shadow", {})
    print(f"Permisos /etc/shadow: {shadow.get('permisos', 'desconocidos')}")
    return 0


def _show(args, cfg, admin) -> int:
    con = store.abrir(rutas.DB)
    if args.que == "baseline":
        return _show_baseline(con, args.json)
    filas = store.listar_hallazgos(con, args.limite)
    if args.json:
        salida.emitir_json({"que": "hallazgos", "hallazgos": [
            {"id": f[0], "severidad": f[1], "regla": f[2], "detalle": f[3], "huella": f[4]} for f in filas]})
        return 0
    for f in filas:
        print(f"[{f[1]}] #{f[0]} {f[2]}: {f[3]}")
    if not filas:
        print("Sin hallazgos registrados.")
    return 0


def _verificar_auditoria(args, cfg, admin) -> int:
    ruta = rutas.LOG
    try:
        ok, linea, motivo = auditlog.verificar(ruta)
    except FileNotFoundError:
        print(f"No existe el log de auditoria: {ruta}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"No se pudo leer el log de auditoria {ruta}: {e.strerror or e}", file=sys.stderr)
        return 1
    if ok:
        if args.json:
            salida.emitir_json({"integra": True, "linea": None, "motivo": None, "codigo_salida": 0})
        else:
            print("Cadena de auditoria integra.")
        return 0
    print(f"Cadena de auditoria rota en la linea {linea}: {motivo}", file=sys.stderr)
    if args.json:  # una cadena rota es un resultado, no un error de uso: el JSON va a stdout y el codigo es 5
        salida.emitir_json({"integra": False, "linea": linea, "motivo": motivo, "codigo_salida": SALIDA_AUDITORIA_ROTA})
    return SALIDA_AUDITORIA_ROTA


def _auditoria(args, cfg, admin) -> int:
    """Ultimas entradas del log de auditoria, la mas reciente primero. Solo lectura y sin verificar la cadena
    (eso es verificar-auditoria); no se audita su uso, como el resto de las lecturas (show, verificar-auditoria,
    admin-estado). Si el log no existe o no se puede leer, se niega con un mensaje generico y codigo 1."""
    try:
        entradas, ilegibles = auditlog.leer_recientes(rutas.LOG, args.limite, args.desde, args.regla)
    except (OSError, ValueError):
        print("Error: no se pudo leer el log de auditoria", file=sys.stderr)
        return 1
    if args.json:
        salida.emitir_json({"entradas": entradas, "devueltas": len(entradas), "lineas_ilegibles": ilegibles})
        return 0
    for e in entradas:
        print(f"{buzon.sanear(e['marca'], 40)}  {buzon.sanear(e['regla'], MAX_REGLA_AUDITORIA)}"
              f"  [{buzon.sanear(e['severidad'], 20)}]  {buzon.sanear(e['detalle'], MAX_DETALLE_AUDITORIA)}")
    if not entradas:
        print("Sin entradas.")
    if ilegibles:
        print(f"Aviso: {ilegibles} linea(s) ilegible(s) ignorada(s) en el log de auditoria", file=sys.stderr)
    return 0


def _grupo_admin_legible() -> str:
    """Grupo de admins de la configuracion si es legible (un usuario sin privilegios puede no poder leerla)."""
    try:
        return config.cargar().grupo_admin
    except config.ConfigError:
        return config.GRUPO_ADMIN_POR_DEFECTO


def _solicitar(argv: list[str]) -> int:
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print("Uso: bastionlx solicitar RUTA_BINARIO [ARGUMENTOS...]", file=sys.stderr)
        return 1
    if os.geteuid() == 0:
        print("Error: 'solicitar' es para usuarios sin privilegios (una solicitud de root se descarta).", file=sys.stderr)
        return 1
    codigo, mensaje = buzon.solicitar(argv, catalogo.entorno_real(_grupo_admin_legible()))
    print(mensaje, file=sys.stdout if codigo == 0 else sys.stderr)
    return codigo


def _estado(args) -> int:
    codigo, texto = buzon.mostrar_estado(os.getuid())
    print(texto, file=sys.stdout if codigo == 0 else sys.stderr)
    return codigo


def _pendientes(args, cfg, admin) -> int:
    syslog = _crear_syslog(cfg)
    log = auditlog.LogAuditoria(rutas.LOG, ancla=syslog.anclar if syslog else None)
    try:
        res = buzon.pasada(buzon.contexto_real(cfg.grupo_admin, log))
    except buzon.ErrorBuzon as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    for aviso in res.avisos:
        print(f"Aviso: {aviso}", file=sys.stderr)
    _alertar(store.abrir(rutas.DB), res.hallazgos, cfg)
    if args.json:  # Ingeridas/Descartadas pasan a campos del documento
        salida.emitir_json({
            "ingeridas": len(res.ingeridas),
            "descartadas": sum(res.descartes.values()),
            "motivos_descarte": dict(sorted(res.descartes.items())),
            "pendientes": [_solicitud_json(s) for s in res.pendientes],
        })
        return 0
    print(buzon.formatear(res))
    return 0


def _solicitud_json(s: dict) -> dict:
    """Una solicitud para --json: las mismas claves siempre (null / [] si no aplican), tipo operacion o proceso.
    Los textos van sin sanear (el JSON los escapa); el cliente debe mostrarlos como texto, nunca interpretarlos."""
    es_proceso = s["tipo"] == "proceso"
    r = None if es_proceso else catalogo.resumen(s["argv"])
    d = (s["efecto"] or {}).get("proceso") or {} if es_proceso else None
    return {
        "id": s["id"],
        "tipo": s["tipo"],
        "solicitante": s["solicitante_nombre"],
        "uid": s["solicitante_uid"],
        "severidad": s["severidad"],
        "estado": s["estado"],
        "creada": s["creada"],
        "operacion": r["operacion"] if r else None,
        "objetivo": r["objetivo"] if r else None,
        "grupos": list(r["grupos"]) if r else [],
        "argv": list(s["argv"]) if s["argv"] is not None else None,
        "hash_argv": s["hash_argv"] or None,
        "proceso": None if d is None else {k: d.get(k) for k in ("pid", "nombre", "exe", "usuario", "regla", "cmdline")},
        "hash_proceso": cuarentena.hash_solicitud(s) if es_proceso else None,
        "resultado": s["resultado"],
    }


# --- decisiones del admin sobre solicitudes ------------------------------------------------------

def _chown(ruta: str, uid: int, gid: int) -> None:
    os.chown(ruta, uid, gid)  # se resuelve al llamar: los tests sustituyen os.chown


def _ejecutar(argv: list[str], **opciones):
    """Ejecucion real de una solicitud aprobada (opciones fijadas por el ejecutor; sesion propia y, si vence
    el timeout, SIGKILL a todo el grupo de procesos); los tests lo sustituyen."""
    return ejecutor.ejecutar_proceso(argv, **opciones)


def _dependencias(cfg: config.Config) -> ejecutor.Dependencias:
    """Base, log (con ancla syslog), catalogo real, notificadores y estado publico para el ejecutor.
    El rechazo automatico de vencidas (al leer) se audita igual que en `pendientes`."""
    syslog = _crear_syslog(cfg)
    log = auditlog.LogAuditoria(rutas.LOG, ancla=syslog.anclar if syslog else None)
    entorno = catalogo.entorno_real(cfg.grupo_admin)
    res = buzon.Resultado()
    ctx = buzon.Contexto(entorno=entorno, log=log, chown=_chown)
    sol = Solicitudes(rutas.DB, al_rechazar_auto=buzon._auditar_rechazo_auto(ctx, lambda: sol, res))

    def notificar(hallazgos: list[dict]) -> None:
        for nombre, notificador in _crear_notificadores(cfg, syslog):
            try:
                notificador.enviar_lote(hallazgos)
            except Exception as e:
                print(f"Aviso: el notificador {nombre} fallo: {e}", file=sys.stderr)

    def escribir_estado(uid: int) -> None:
        buzon.escribir_estado(uid, buzon.registro_publico(sol, uid), _chown)

    return ejecutor.Dependencias(sol=sol, log=log, entorno=entorno, notificar=notificar,
                                 escribir_estado=escribir_estado, ejecutor=_ejecutar,
                                 aprobador=aprobacion.AprobadorDirecto(),
                                 avisos=res.avisos)


def _informar(dep: ejecutor.Dependencias, r: ejecutor.Resultado, documento: dict | None = None) -> int:
    """Muestra el resultado. Con `documento` (--json) y codigo 0, stdout es solo ese documento JSON; un error
    sale igual que sin --json (stderr, stdout vacio)."""
    for aviso in dep.avisos:
        print(f"Aviso: {aviso}", file=sys.stderr)
    if r.codigo == 0 and documento is not None:
        salida.emitir_json(documento)
    elif r.codigo == ejecutor.SALIDA_ERROR:
        print(f"Error: {r.mensaje}", file=sys.stderr)
    else:
        print(r.mensaje, file=sys.stdout if r.codigo == 0 else sys.stderr)
    dep.sol.cerrar()
    return r.codigo


def _ver_proceso(s: dict) -> str:
    """`ver` de una solicitud de tipo proceso (cuarentena): todo saneado."""
    d = (s["efecto"] or {}).get("proceso") or {}
    return "\n".join([
        f"id:          {s['id']}",
        f"tipo:        {s['tipo']}",
        f"solicitante: {buzon.sanear(s['solicitante_nombre'], 64)} (uid {s['solicitante_uid']})",
        f"severidad:   {s['severidad']}",
        f"estado:      {s['estado']}",
        f"creada:      {s['creada']}",
        f"pid:         {buzon.sanear(d.get('pid', '?'), 12)}",
        f"nombre:      {buzon.sanear(d.get('nombre') or '-', 64)}",
        f"exe:         {buzon.sanear(d.get('exe') or '-', 200)}",
        f"usuario:     {buzon.sanear(d.get('usuario') or '-', 64)}",
        f"regla:       {buzon.sanear(d.get('regla') or '-', 40)}",
        f"cmdline:     {buzon.sanear(d.get('cmdline') or '-', buzon.MAX_CMDLINE)}",
        f"resultado:   {buzon.sanear(s['resultado'] or '-', 400)}",
        f"hash:        {cuarentena.hash_solicitud(s)}",
    ])


def _ver(args, cfg, admin) -> int:
    dep = _dependencias(cfg)
    s = dep.sol.obtener(args.id)
    if s is None:
        return _informar(dep, ejecutor.Resultado(1, f"no existe la solicitud #{args.id}"))
    documento = _solicitud_json(s) if args.json else None
    if s["tipo"] == "proceso":
        return _informar(dep, ejecutor.Resultado(0, _ver_proceso(s)), documento)
    r = catalogo.resumen(s["argv"])
    lineas = [
        f"id:          {s['id']}",
        f"tipo:        {s['tipo']}",
        f"solicitante: {buzon.sanear(s['solicitante_nombre'], 64)} (uid {s['solicitante_uid']})",
        f"severidad:   {s['severidad']}",
        f"estado:      {s['estado']}",
        f"creada:      {s['creada']}",
        f"operacion:   {r['operacion']}",
        f"objetivo:    {buzon.sanear(r['objetivo'], 64)}",
        f"grupos:      {buzon.sanear(','.join(r['grupos']) or '-', buzon.MAX_ARGV_TEXTO)}",
        f"argv:        {buzon.argv_completo(s['argv'])}",
        f"hash_argv:   {s['hash_argv'] or '-'}",
    ]
    return _informar(dep, ejecutor.Resultado(0, "\n".join(lineas)), documento)


def _aprobar(args, cfg, admin) -> int:
    dep = _dependencias(cfg)
    return _informar(dep, ejecutor.aprobar(dep, args.id, admin))


def _rechazar(args, cfg, admin) -> int:
    dep = _dependencias(cfg)
    return _informar(dep, ejecutor.rechazar(dep, args.id, admin, args.motivo))


def _resolver(args, cfg, admin) -> int:
    if args.ejecutada == args.no_ejecutada:
        print("Error: indica exactamente una de --ejecutada o --no-ejecutada.", file=sys.stderr)
        return 1
    dep = _dependencias(cfg)
    return _informar(dep, ejecutor.resolver(dep, args.id, admin, ejecutada=args.ejecutada))


def _decidir_proceso(args, cfg, admin, accion: str) -> int:
    dep = _dependencias(cfg)
    return _informar(dep, cuarentena.decidir(dep, _sistema_procesos(), args.id, admin, accion))


def _liberar(args, cfg, admin) -> int:
    return _decidir_proceso(args, cfg, admin, "liberar")


def _terminar(args, cfg, admin) -> int:
    return _decidir_proceso(args, cfg, admin, "terminar")


def _revisar(args, cfg, admin) -> int:
    dep = _dependencias(cfg)
    return _informar(dep, ejecutor.revisar(dep, admin, timedelta(minutes=cfg.plazo_incierta_minutos)))


class _Parser(argparse.ArgumentParser):
    """Los errores de uso salen con 1 (no con el 2 de argparse, que en scan significa 'sospechoso')."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def _id(texto: str) -> int:
    if not (texto.isascii() and texto.isdigit()) or int(texto) == 0:
        raise argparse.ArgumentTypeError(f"id no valido: {texto!r}")
    return int(texto)


def _limite_auditoria(texto: str) -> int:
    if not (texto.isascii() and texto.isdigit()) or len(texto) > 6 or not (
            LIMITE_AUDITORIA_MIN <= int(texto) <= LIMITE_AUDITORIA_MAX):
        raise argparse.ArgumentTypeError(
            f"--limite debe ser un entero entre {LIMITE_AUDITORIA_MIN} y {LIMITE_AUDITORIA_MAX}")
    return int(texto)


def _fecha_desde(texto: str) -> datetime:
    """AAAA-MM-DD o AAAA-MM-DDTHH:MM:SS (ISO 8601, UTC) como datetime con zona."""
    error = argparse.ArgumentTypeError("--desde debe ser una fecha ISO 8601 UTC: AAAA-MM-DD o AAAA-MM-DDTHH:MM:SS")
    if not RE_FECHA_ISO.fullmatch(texto):
        raise error
    try:
        return datetime.fromisoformat(texto).replace(tzinfo=timezone.utc)
    except ValueError:
        raise error from None


def _regla_evento(texto: str) -> str:
    if len(texto) > MAX_REGLA_AUDITORIA or not RE_REGLA_EVENTO.fullmatch(texto):
        raise argparse.ArgumentTypeError("--regla debe ser un nombre de evento (MAYUSCULAS, digitos y guiones)")
    return texto


def _subcomandos(parser: argparse.ArgumentParser) -> dict:
    """nombre -> subparser."""
    return next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices


def _crear_parser() -> _Parser:
    parser = _Parser(prog="bastionlx")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("solicitar", help="(sin sudo) pide una operacion: solicitar /usr/sbin/usermod -aG sudo juan")
    sub.add_parser("estado", help="(sin sudo) estado de tus solicitudes").set_defaults(fn=_estado)
    sub.add_parser("pendientes", help="(admin) ingiere el buzon y lista las pendientes").set_defaults(fn=_pendientes)
    sub.add_parser("init-baseline", help="(admin) captura el estado actual como baseline").set_defaults(fn=_init_baseline)
    sub.add_parser("scan", help="(admin) compara el estado actual con la baseline").set_defaults(fn=_scan)
    p_show = sub.add_parser("show", help="(admin) muestra la baseline o los ultimos hallazgos")
    p_show.add_argument("que", nargs="?", choices=["hallazgos", "baseline"], default="hallazgos")
    p_show.add_argument("--limite", type=int, default=20)
    p_show.set_defaults(fn=_show)
    sub.add_parser("verificar-auditoria", help="(admin) verifica la cadena de hashes del log de auditoria").set_defaults(fn=_verificar_auditoria)
    p_ver = sub.add_parser("ver", help="(admin) muestra una solicitud")
    p_ver.add_argument("id", type=_id)
    p_ver.set_defaults(fn=_ver)
    p_aprobar = sub.add_parser("aprobar", help="(admin) aprueba una pendiente y la ejecuta")
    p_aprobar.add_argument("id", type=_id)
    p_aprobar.set_defaults(fn=_aprobar)
    p_rechazar = sub.add_parser("rechazar", help="(admin) rechaza una pendiente")
    p_rechazar.add_argument("id", type=_id)
    p_rechazar.add_argument("--motivo", default=None, help=f"texto opcional (max {ejecutor.MAX_MOTIVO})")
    p_rechazar.set_defaults(fn=_rechazar)
    p_resolver = sub.add_parser("resolver", help="(admin) resuelve una incierta")
    p_resolver.add_argument("id", type=_id)
    p_resolver.add_argument("--ejecutada", action="store_true")
    p_resolver.add_argument("--no-ejecutada", action="store_true")
    p_resolver.set_defaults(fn=_resolver)
    for nombre, fn, ayuda in (("liberar", _liberar, "reanuda (SIGCONT) un proceso en cuarentena"),
                              ("terminar", _terminar, "mata (SIGKILL) un proceso en cuarentena; no se deshace")):
        p = sub.add_parser(nombre, help=f"(admin) {ayuda}")
        p.add_argument("id", type=_id)
        p.set_defaults(fn=fn)
    sub.add_parser("revisar", help="(admin) pasa a incierta las ejecuciones colgadas").set_defaults(fn=_revisar)
    p_login = sub.add_parser("login", help="(admin) abre sesion con contrasena y codigo TOTP (se piden por terminal)")
    p_login.add_argument("--token", action="store_true",
                         help="sin terminal: lee contrasena y codigo (una linea cada uno) de stdin e imprime el token")
    p_logout = sub.add_parser("logout", help="(admin) cierra la sesion")
    p_logout.add_argument("--todas", action="store_true", help="cierra todas tus sesiones")
    sub.add_parser("sesion", help="(admin) muestra el estado de tu sesion (renueva la inactividad)")
    sub.add_parser("cambiar-clave", help="(admin) cambia tu contrasena y cierra tus sesiones")
    sub.add_parser("totp-reiniciar", help="(admin) genera un secreto TOTP nuevo y cierra tus sesiones")
    for nombre, ayuda in (("admin-alta", "da de alta las credenciales de un admin"),
                          ("admin-reset", "reinicia las credenciales de un admin"),
                          ("admin-desbloquear", "levanta el bloqueo de login de un admin")):
        p = sub.add_parser(nombre, help=f"(root directo) {ayuda}")
        p.add_argument("usuario")
        p.set_defaults(fn={"admin-alta": _admin_alta, "admin-reset": _admin_reset,
                           "admin-desbloquear": _admin_desbloquear}[nombre])
    p_estado = sub.add_parser("admin-estado", help="(root directo) estado de las credenciales y bloqueos")
    p_estado.add_argument("usuario", nargs="?", default=None)
    p_estado.set_defaults(fn=_admin_estado)
    p_aud = sub.add_parser("auditoria", help="(admin) ultimas entradas del log de auditoria (mas recientes primero)")
    p_aud.add_argument("--desde", type=_fecha_desde, default=None, metavar="FECHA",
                       help="solo desde esta fecha ISO 8601 UTC (AAAA-MM-DD o AAAA-MM-DDTHH:MM:SS)")
    p_aud.add_argument("--regla", type=_regla_evento, default=None, metavar="EVENTO",
                       help="solo entradas de esta regla (igualdad exacta, p. ej. LOGIN-FALLIDO)")
    p_aud.add_argument("--limite", type=_limite_auditoria, default=LIMITE_AUDITORIA_DEFECTO, metavar="N",
                       help=f"maximo de entradas ({LIMITE_AUDITORIA_MIN} a {LIMITE_AUDITORIA_MAX}, por defecto"
                            f" {LIMITE_AUDITORIA_DEFECTO})")
    p_aud.set_defaults(fn=_auditoria)
    for nombre, fn in (("login", _login), ("logout", _logout), ("sesion", _sesion),
                       ("cambiar-clave", _cambiar_clave), ("totp-reiniciar", _totp_reiniciar)):
        sub.choices[nombre].set_defaults(fn=fn)
    for nombre in ("pendientes", "ver", "sesion", "show", "verificar-auditoria", "scan", "auditoria"):
        sub.choices[nombre].add_argument("--json", action="store_true",
                                         help="salida en un unico documento JSON (ver docs/formato-json.md)")
    for nombre in autenticador.CON_SESION:  # modo token (2.9) en todos los comandos con sesion que no piden contrasenas
        if nombre not in autenticador.SIN_TOKEN:
            sub.choices[nombre].add_argument("--token-stdin", action="store_true",
                                             help="la primera linea de stdin es el token de sesion")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] == "solicitar":  # el resto es el argv de la operacion: argparse no debe interpretarlo
        return _solicitar(argv[1:])
    args = _crear_parser().parse_args(argv)
    if args.cmd in ZONA_ROOT:  # tienen su propia comprobacion de root directo y no pasan por la puerta de sesion
        return _zona_root(args)
    if args.cmd in SIN_PRIVILEGIOS:
        return args.fn(args)
    return _zona_admin(args)  # por defecto TODO lo demas: roles y puerta de sesion (que niega lo no clasificado)


if __name__ == "__main__":
    sys.exit(main())
