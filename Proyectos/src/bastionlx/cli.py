"""CLI de bastionlx (Fase 1: forense de solo lectura)."""
import argparse
import sys

from bastionlx import config
from bastionlx.alertas import auditlog
from bastionlx.alertas.base import seleccionar
from bastionlx.alertas.email import NotificadorEmail
from bastionlx.alertas.syslog import NotificadorSyslog
from bastionlx.baseline import store
from bastionlx.collectors import procesos, sudoers, usuarios
from bastionlx.rules import motor

DB_POR_DEFECTO = "bastionlx.db"

# Códigos de salida (prioridad 1 > 3 > 6 > 4 > 2 > 0); 1 = error de uso
SALIDA_SOSPECHOSO = 2
SALIDA_CRITICO = 3
SALIDA_INCOMPLETA = 4
SALIDA_AUDITORIA_ROTA = 5  # solo verificar-auditoria
SALIDA_AUDITORIA_FALLIDA = 6  # solo scan: no se pudo escribir el log de auditoría


def _recolectar() -> dict:
    """Ejecuta los tres collectors y devuelve el estado actual."""
    return {
        "usuarios": usuarios.recolectar(),
        "sudoers": sudoers.recolectar(),
        "procesos": procesos.recolectar(),
    }


def _errores(estado: dict) -> list[str]:
    """Fuentes que algún collector no pudo leer."""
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
    """Notificadores activos según la configuración."""
    activos = []
    if cfg.alerta_syslog and syslog is not None:
        activos.append(("syslog", syslog))
    if cfg.alerta_email:
        activos.append(("email", NotificadorEmail()))
    return activos


def _alertar(con, hallazgos: list[dict], cfg: config.Config) -> bool:
    """Notifica y audita los hallazgos seleccionados. Devuelve False si no se pudo escribir el log de auditoría;
    un fallo de notificador no altera el código de salida."""
    seleccionados = seleccionar(hallazgos, store.huellas_vistas(con))
    if not seleccionados:
        return True
    syslog = _crear_syslog(cfg)
    auditado = True
    try:  # la auditoría se escribe siempre, antes y con independencia de los notificadores
        log = auditlog.LogAuditoria(cfg.auditoria_ruta, ancla=syslog.anclar if syslog else None)
        for h in seleccionados:
            log.registrar(h)
    except Exception as e:
        auditado = False
        print(f"Aviso: no se pudo escribir el log de auditoría {cfg.auditoria_ruta}: {e}", file=sys.stderr)
    entregado = False
    for nombre, notificador in _crear_notificadores(cfg, syslog):
        try:
            notificador.enviar_lote(seleccionados)
            entregado = True
        except Exception as e:
            print(f"Aviso: el notificador {nombre} falló: {e}", file=sys.stderr)
    if entregado:
        store.registrar_vistas(con, [h["huella"] for h in seleccionados if h["severidad"] == motor.SOSPECHOSO])
    return auditado


def _init_baseline(args) -> int:
    con = store.abrir(args.db)
    estado = _recolectar()
    errores = _errores(estado)
    _avisar_errores(errores)
    snapshot_id = store.guardar_snapshot(con, "baseline", estado)
    print(f"Baseline {snapshot_id} guardada en {args.db}")
    if errores:
        detalle = "; ".join(errores)
        print(f"Baseline incompleta: no se pudo leer {detalle}", file=sys.stderr)
        return SALIDA_INCOMPLETA
    return 0


def _scan(args) -> int:
    try:
        cfg = config.cargar(args.config)
    except config.ConfigError as e:
        print(f"Error de configuración: {e}", file=sys.stderr)
        return 1
    con = store.abrir(args.db)
    baseline = store.ultima_baseline(con)
    if baseline is None:
        print("No hay baseline: ejecuta 'init-baseline' primero.", file=sys.stderr)
        return 1
    estado = _recolectar()
    errores = _errores(estado)
    _avisar_errores(errores)
    hallazgos = motor.comparar(estado, baseline)
    snapshot_id = store.guardar_snapshot(con, "scan", estado)
    store.guardar_hallazgos(con, snapshot_id, hallazgos)
    for h in hallazgos:  # ya vienen ordenados por severidad
        print(f"[{h['severidad']}] {h['regla']}: {h['detalle']}")
    auditado = _alertar(con, hallazgos, cfg)
    severidades = {h["severidad"] for h in hallazgos}
    if errores:
        print("Verificación incompleta: " + "; ".join(errores))
    elif not hallazgos:
        print("Sin desviaciones.")
    if motor.CRITICO in severidades:  # el aviso de auditoría ya se imprimió por stderr en _alertar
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


def _show(args) -> int:
    con = store.abrir(args.db)
    if args.que == "baseline":
        return _show_baseline(con)
    filas = store.listar_hallazgos(con, args.limite)
    for f in filas:
        print(f"[{f[1]}] #{f[0]} {f[2]}: {f[3]}")
    if not filas:
        print("Sin hallazgos registrados.")
    return 0


def _verificar_auditoria(args) -> int:
    ruta = args.log
    if ruta is None:
        try:
            ruta = config.cargar(args.config).auditoria_ruta
        except config.ConfigError as e:
            print(f"Error de configuración: {e}", file=sys.stderr)
            return 1
    try:
        ok, linea, motivo = auditlog.verificar(ruta)
    except FileNotFoundError:
        print(f"No existe el log de auditoría: {ruta}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"No se pudo leer el log de auditoría {ruta}: {e.strerror or e}", file=sys.stderr)
        return 1
    if ok:
        print("Cadena de auditoría íntegra.")
        return 0
    print(f"Cadena de auditoría rota en la línea {linea}: {motivo}", file=sys.stderr)
    return SALIDA_AUDITORIA_ROTA


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bastionlx")
    parser.add_argument("--db", default=DB_POR_DEFECTO, help="ruta de la base SQLite")
    parser.add_argument("--config", default=None, help=f"fichero TOML opcional (por defecto {config.RUTA_POR_DEFECTO})")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-baseline", help="captura el estado actual como baseline").set_defaults(fn=_init_baseline)
    sub.add_parser("scan", help="compara el estado actual con la baseline").set_defaults(fn=_scan)
    p_show = sub.add_parser("show", help="muestra la baseline o los últimos hallazgos")
    p_show.add_argument("que", nargs="?", choices=["hallazgos", "baseline"], default="hallazgos")
    p_show.add_argument("--limite", type=int, default=20)
    p_show.set_defaults(fn=_show)
    p_aud = sub.add_parser("verificar-auditoria", help="verifica la cadena de hashes del log de auditoría")
    p_aud.add_argument("--log", default=None, help="ruta del log de auditoría (por defecto auditoria.ruta de la configuración)")
    p_aud.set_defaults(fn=_verificar_auditoria)
    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
