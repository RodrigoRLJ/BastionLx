"""CLI de bastionlx: forense (Fases 1-2) y bastionado activo (Fase 3).

Zona sin privilegios: solicitar, estado. Zona de administracion (ZONA_ADMIN): exige admin (bastionado.roles)
antes de hacer nada; si no, mensaje, codigo 1 y registro del intento. Rutas fijas (bastionlx.rutas).
"""
import argparse
import os
import sys
from datetime import datetime, timedelta, timezone

from bastionlx import config, rutas
from bastionlx.alertas import auditlog
from bastionlx.alertas.base import seleccionar
from bastionlx.alertas.email import NotificadorEmail
from bastionlx.alertas.syslog import NotificadorSyslog
from bastionlx.baseline import store
from bastionlx.bastionado import aprobacion, buzon, catalogo, cuarentena, efectos, ejecutor, intentos, roles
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
              "ver", "aprobar", "rechazar", "resolver", "revisar", "liberar", "terminar")
REGLA_INTENTO = "INTENTO-NO-AUTORIZADO"
REGLA_AUTORIZADO = "AUTORIZADO"
REGLA_RECONCILIADA = "BASELINE-RECONCILIADA"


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
    return args.fn(args, cfg, admin)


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


def _contener(cfg: config.Config, procesos: list[dict]) -> None:
    """Cuarentena reactiva tras scan (solo con [cuarentena] activa = true)."""
    dep = _dependencias(cfg)
    try:
        cuenta = cuarentena.contener_scan(dep, _sistema_procesos(), procesos, cfg, os.getpid())
    finally:
        dep.sol.cerrar()
    for aviso in dep.avisos:
        print(f"Aviso: {aviso}", file=sys.stderr)
    if any(cuenta.values()):
        print(f"Cuarentena: {cuenta['suspendido']} suspendido(s), {cuenta['fallido']} fallido(s),"
              f" {cuenta['sin-auditar']} sin auditar, {cuenta['tope']} por encima del tope.")


def _scan(args, cfg, admin) -> int:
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
            print(f"[{h['severidad']}] {h['regla']}: {h['detalle']}")
        # lo autorizado se audita (no se notifica); la reconciliacion tambien
        extra = [_entrada_autorizado(h) for h in hallazgos if "autorizado" in h]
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
            print(f"Baseline reconciliada parcialmente (solicitudes {ids}): {claves}")
            extra.append({"severidad": motor.NORMAL, "regla": REGLA_RECONCILIADA,
                          "huella": f"{REGLA_RECONCILIADA}:{nuevo}:{ids}",
                          "detalle": f"baseline {nuevo} reconciliada por las solicitudes {ids}; claves: {claves}"})
    finally:
        sol.cerrar()
    auditado = _alertar(con, hallazgos, cfg, extra)
    if cfg.cuarentena_activa:  # no altera el codigo de salida
        _contener(cfg, estado["procesos"].get("procesos", []))
    severidades = {h["severidad"] for h in hallazgos}
    if errores:
        print("Verificacion incompleta: " + "; ".join(errores))
    elif not hallazgos:
        print("Sin desviaciones.")
    if motor.CRITICO in severidades:  # el aviso de auditoria ya se imprimio por stderr en _alertar
        return SALIDA_CRITICO
    if not auditado:
        return SALIDA_AUDITORIA_FALLIDA
    if errores:
        return SALIDA_INCOMPLETA
    if motor.SOSPECHOSO in severidades:
        return SALIDA_SOSPECHOSO
    return 0


def _show_baseline(con) -> int:
    baseline = store.ultima_baseline(con)
    if baseline is None:
        print("No hay baseline: ejecuta 'init-baseline' primero.", file=sys.stderr)
        return 1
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
        return _show_baseline(con)
    filas = store.listar_hallazgos(con, args.limite)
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
        print("Cadena de auditoria integra.")
        return 0
    print(f"Cadena de auditoria rota en la linea {linea}: {motivo}", file=sys.stderr)
    return SALIDA_AUDITORIA_ROTA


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
    print(buzon.formatear(res))
    return 0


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


def _informar(dep: ejecutor.Dependencias, r: ejecutor.Resultado) -> int:
    for aviso in dep.avisos:
        print(f"Aviso: {aviso}", file=sys.stderr)
    if r.codigo == ejecutor.SALIDA_ERROR:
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
    if s["tipo"] == "proceso":
        return _informar(dep, ejecutor.Resultado(0, _ver_proceso(s)))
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
    return _informar(dep, ejecutor.Resultado(0, "\n".join(lineas)))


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


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] == "solicitar":  # el resto es el argv de la operacion: argparse no debe interpretarlo
        return _solicitar(argv[1:])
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
    args = parser.parse_args(argv)
    if args.cmd in ZONA_ADMIN:
        return _zona_admin(args)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
