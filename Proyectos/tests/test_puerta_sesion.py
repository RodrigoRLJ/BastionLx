"""Bloque 4.5: la puerta unica de sesion de la zona de administracion, la sesion restringida, el limite de
SESION-RECHAZADA y el reloj leido despues de la entrada. Todo con tmp_path, reloj inyectado, Entrada falsa y
entorno de roles simulado: no se toca el sistema real ni /dev/tty."""
import argparse
import inspect
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest

from bastionlx import cli, rutas
from bastionlx.baseline import store
from bastionlx.bastionado import auth_cmd, autenticador, sesiones, totp
from test_auth_cmd import PW, PW2, SECRETO, T0, TTY, TTY2, EntradaFalsa, Sistema, env_root, env_sudo

MSG = "Error: no hay sesion: haz login\n"
MSG_RESTRINGIDA = "Error: debes cambiar la clave: ejecuta cambiar-clave\n"
RAIZ = Path(__file__).resolve().parent.parent


def _subparsers():
    return cli._subcomandos(cli._crear_parser())


# Los subcomandos de administracion salen del parser real: uno nuevo sin clasificar rompe estos tests.
CMDS = [c for c in _subparsers() if c not in autenticador.SIN_SESION and c not in cli.ZONA_ROOT]
CMDS_TOKEN = [c for c in CMDS if c not in autenticador.SIN_TOKEN]


def argv_de(cmd, *extra):
    """cmd con un valor para cada posicional obligatorio (los ids), mas `extra`."""
    sub = _subparsers()[cmd]
    obligatorios = ["1" for a in sub._actions if not a.option_strings and a.nargs is None and a.dest != "help"]
    return [cmd, *obligatorios, *extra]


class Espia:
    def __init__(self):
        self.llamadas = []

    def __call__(self, args, cfg, admin):
        self.llamadas.append((args.cmd, getattr(args, "puerta", "sin-atributo"), admin.nombre))
        return 0


@pytest.fixture
def s(tmp_path, monkeypatch, capsys, autenticador_real):
    return Sistema(tmp_path, monkeypatch, capsys)


@pytest.fixture
def espia(monkeypatch):
    """Sustituye el manejador de cada subcomando de administracion por un espia: comprueba si la logica llega."""
    e = Espia()
    for cmd in CMDS:
        monkeypatch.setattr(cli, _subparsers()[cmd].get_default("fn").__name__, e)
    return e


def rechazos(s):
    return s.eventos("SESION-RECHAZADA")


# ---------------------------------------------------------------- clasificacion

def test_conjuntos_exactos_y_cobertura_del_parser():
    assert set(autenticador.SIN_SESION) == {"solicitar", "estado", "login"}
    assert set(cli.ZONA_ROOT) == {"admin-alta", "admin-reset", "admin-desbloquear", "admin-estado"}
    assert set(autenticador.CON_SESION) == {
        "pendientes", "ver", "aprobar", "rechazar", "resolver", "revisar", "liberar", "terminar", "scan",
        "init-baseline", "show", "verificar-auditoria", "logout", "sesion", "cambiar-clave", "totp-reiniciar",
        "auditoria"}
    assert set(autenticador.PERMITIDOS_RESTRINGIDA) == {"logout", "sesion", "cambiar-clave"}
    listas = [set(autenticador.SIN_SESION), set(autenticador.CON_SESION), set(cli.ZONA_ROOT)]
    assert sum(len(x) for x in listas) == len(set().union(*listas))  # disjuntas
    assert set(_subparsers()) == set().union(*listas)  # ningun subcomando del parser queda sin clasificar
    assert set(cli.ZONA_ADMIN) | (set(cli.ZONA_AUTH) - {"login"}) == set(autenticador.CON_SESION)
    assert set(CMDS) == set(autenticador.CON_SESION)


def test_subcomando_sin_clasificar_se_niega_aunque_haya_sesion(s, monkeypatch):
    s.crear()
    s.login()
    s.avanzar(30)
    llamadas = []
    original = cli._crear_parser

    def con_falso():
        p = original()
        accion = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction))
        accion.add_parser("falso").set_defaults(fn=lambda *a: llamadas.append(a) or 0)
        return p

    monkeypatch.setattr(cli, "_crear_parser", con_falso)
    r = s.run("falso")
    assert r.codigo == 1 and "sin clasificar" in r.err and "Traceback" not in r.err and llamadas == []
    assert s.sesion_cli().estado == "valida"


def test_comando_nuevo_va_por_defecto_a_la_zona_de_administracion(s, monkeypatch):
    """Un subcomando que nadie ha enrutado ni clasificado no puede ejecutarse sin roles ni puerta."""
    llamadas = []
    original = cli._crear_parser

    def con_falso():
        p = original()
        accion = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction))
        accion.add_parser("falso").set_defaults(fn=lambda *a: llamadas.append(a) or 0)
        return p

    monkeypatch.setattr(cli, "_crear_parser", con_falso)
    r = s.run("falso", env=env_sudo(miembros=()))  # ni siquiera es admin
    assert r.codigo == 1 and "no estas autorizado" in r.err and llamadas == []


# ---------------------------------------------------------------- cada comando de administracion

@pytest.mark.parametrize("cmd", CMDS)
def test_sin_sesion_se_niega_y_audita(s, espia, cmd):
    s.crear()
    r = s.run(*argv_de(cmd), secretos=[PW, PW2, PW2])
    assert r.codigo == 1 and r.err == MSG and r.out == "" and r.entrada.pedidos == 0 and espia.llamadas == []
    ev = rechazos(s)
    assert len(ev) == 1 and ev[0]["severidad"] == "sospechoso"
    for texto in ("uid=1500", "usuario=admin1", f"comando={cmd}", "motivo=sin sesion", f"terminal {TTY}"):
        assert texto in ev[0]["detalle"]
    assert len(s.alertas_de("SESION-RECHAZADA")) == 1


@pytest.mark.parametrize("cmd", CMDS)
def test_con_sesion_valida_llega_a_la_logica(s, espia, cmd):
    s.crear()
    s.login()
    s.avanzar(30)
    r = s.run(*argv_de(cmd))
    assert r.codigo == 0 and r.err == ""
    assert len(espia.llamadas) == 1 and espia.llamadas[0][0] == cmd and espia.llamadas[0][2] == "admin1"
    assert espia.llamadas[0][1].estado == "valida" and espia.llamadas[0][1].sesion.usuario == "admin1"
    assert rechazos(s) == []


@pytest.mark.parametrize("cmd", CMDS)
def test_sesion_caducada_se_niega_y_audita(s, espia, cmd):
    s.crear()
    s.login()
    s.avanzar(901)
    r = s.run(*argv_de(cmd), secretos=[PW, PW2, PW2])
    assert r.codigo == 1 and r.err == MSG and r.entrada.pedidos == 0 and espia.llamadas == []
    assert len(s.eventos("SESION-EXPIRADA")) == 1
    ev = rechazos(s)
    assert len(ev) == 1 and "motivo=caducada" in ev[0]["detalle"]


@pytest.mark.parametrize("cmd", CMDS)
def test_sesion_de_otra_terminal_se_niega(s, espia, cmd):
    s.crear()
    s.login()
    r = s.run(*argv_de(cmd), secretos=[PW, PW2, PW2], env=env_sudo(TTY2))
    assert r.codigo == 1 and r.err == MSG and espia.llamadas == []
    assert s.sesion_cli().estado == "valida"
    assert f"terminal {TTY2}" in rechazos(s)[0]["detalle"]


@pytest.mark.parametrize("cmd", CMDS)
def test_sesion_de_otro_uid_o_usuario_se_niega(s, espia, cmd):
    s.crear()
    t, c = sesiones.identidad_terminal(TTY)
    sesiones.crear_sesion_cli(s.con(), "admin1", 9999, t, c, s.t)  # mismo nombre y terminal, otro uid
    r = s.run(*argv_de(cmd), secretos=[PW, PW2, PW2])
    assert r.codigo == 1 and r.err == MSG and espia.llamadas == []
    con = s.con()
    con.execute("DELETE FROM sesiones")
    con.commit()
    sesiones.crear_sesion_cli(con, "ana", 1001, t, c, s.t)  # sesion de otro usuario en la misma terminal
    r = s.run(*argv_de(cmd), secretos=[PW, PW2, PW2])
    assert r.codigo == 1 and r.err == MSG and espia.llamadas == []


@pytest.mark.parametrize("cmd", CMDS)
def test_base_bloqueada_o_corrupta_niega_y_no_ejecuta_la_logica(s, espia, monkeypatch, cmd):
    s.crear()
    s.login()
    s.avanzar(30)
    generico = f"Error: {auth_cmd.MSG_GENERICO}\n"
    # base corrupta
    (s.tmp / "t.db").write_bytes(b"esto no es sqlite" * 50)
    r = s.run(*argv_de(cmd), secretos=[PW, PW2, PW2])
    assert r.codigo == 1 and r.err == generico and espia.llamadas == []
    # base bloqueada al abrir
    def bloqueada(ruta):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(store, "abrir", bloqueada)
    r = s.run(*argv_de(cmd), secretos=[PW, PW2, PW2])
    assert r.codigo == 1 and r.err == generico and espia.llamadas == []


@pytest.mark.parametrize("fallo", [store.ErrorEstadoAuth("detalle interno"), sqlite3.OperationalError("locked"),
                                   sesiones.ErrorSesion("x"), RuntimeError("inesperado"), ValueError("v")])
def test_error_en_la_validacion_o_inesperado_niega_sin_traceback(s, espia, monkeypatch, fallo):
    s.crear()
    s.login()
    s.avanzar(30)

    def falla(*a, **k):
        raise fallo

    monkeypatch.setattr(sesiones, "validar_sesion_cli", falla)
    r = s.run("show")
    assert r.codigo == 1 and r.err == f"Error: {auth_cmd.MSG_GENERICO}\n" and espia.llamadas == []
    assert "detalle" not in r.err and "Traceback" not in r.err
    ev = rechazos(s)  # hay base: queda registrado
    assert len(ev) == 1 and "motivo=no verificable" in ev[0]["detalle"]


def test_fila_de_sesion_corrupta_niega(s, espia):
    s.crear()
    s.login()
    con = s.con()
    con.execute("UPDATE sesiones SET creada = 'basura'")
    con.commit()
    con.close()
    r = s.run("show")
    assert r.codigo == 1 and r.err == f"Error: {auth_cmd.MSG_GENERICO}\n" and espia.llamadas == []


def test_reloj_incoherente_niega(s, espia):
    s.crear()
    s.login()
    s.t = -5
    r = s.run("show")
    assert r.codigo == 1 and espia.llamadas == []


def test_error_al_construir_la_puerta_niega(s, monkeypatch):
    def rota(cfg, env):
        raise RuntimeError("no")

    monkeypatch.setattr(cli, "_autenticador", rota)
    r = s.run("show")
    assert r.codigo == 1 and r.err == f"Error: {auth_cmd.MSG_GENERICO}\n"


@pytest.mark.parametrize("devuelto", [None, True, 0, "ok"])
def test_una_puerta_que_no_devuelve_permiso_niega(s, monkeypatch, devuelto):
    class Rara(autenticador.Autenticador):
        def exigir(self, args, admin):
            return devuelto

    monkeypatch.setattr(cli, "_autenticador", lambda cfg, env: Rara())
    assert s.run("show").codigo == 1


def test_la_puerta_va_despues_de_roles_y_antes_de_la_logica(s, espia):
    s.crear()
    s.login()
    r = s.run("show", env=env_sudo(miembros=()))  # sesion abierta, pero ya no es del grupo: lo niega roles
    assert r.codigo == 1 and "no estas autorizado" in r.err and espia.llamadas == []
    assert rechazos(s) == []


def test_con_sesion_los_comandos_reales_funcionan(s):
    s.crear()
    s.login()
    s.avanzar(30)
    r = s.run("show", "hallazgos")
    assert r.codigo == 0 and "Sin hallazgos" in r.out
    assert s.run("sesion").codigo == 0
    assert s.run("verificar-auditoria").codigo != 2  # no llega a rechazarse por sesion
    assert rechazos(s) == []


# ---------------------------------------------------------------- sin sesion

def test_solicitar_y_estado_no_pasan_por_la_puerta(s, monkeypatch):
    def prohibida(cfg, env):
        raise AssertionError("la puerta no se evalua para empleados")

    monkeypatch.setattr(cli, "_autenticador", prohibida)
    monkeypatch.setattr(cli, "_solicitar", lambda argv: 0)
    monkeypatch.setattr(cli.buzon, "mostrar_estado", lambda uid: (0, "sin solicitudes"))
    assert s.run("solicitar", "/usr/sbin/usermod", "-aG", "sudo", "juan", env=env_sudo(miembros=())).codigo == 0
    r = s.run("estado", env=env_sudo(miembros=()))
    assert r.codigo == 0 and "sin solicitudes" in r.out


def test_login_funciona_sin_sesion(s):
    s.crear()
    assert s.login().codigo == 0 and s.sesion_cli().estado == "valida"


def test_ayuda_funciona_sin_sesion(s, capsys):
    for argv in (["--help"], ["-h"]):
        with pytest.raises(SystemExit) as e:
            cli.main(argv)
        assert e.value.code == 0
    for cmd in _subparsers():
        if cmd == "solicitar":
            continue  # lo atiende main antes del parser
        for ayuda in ("-h", "--help"):
            with pytest.raises(SystemExit) as e:
                cli.main([cmd, ayuda])
            assert e.value.code == 0, cmd
    out = capsys.readouterr().out
    assert "--token-stdin" in out
    assert s.eventos() == []


def test_todos_los_comandos_con_sesion_aceptan_token_stdin(s):
    """Fase 5 (5.1): cambiar-clave y totp-reiniciar ya aceptan el modo token (antes el parser lo rechazaba)."""
    assert autenticador.SIN_TOKEN == () and set(CMDS_TOKEN) == set(CMDS)
    for cmd in CMDS:
        assert any("--token-stdin" in a.option_strings for a in _subparsers()[cmd]._actions), cmd


# ---------------------------------------------------------------- bastionlx-env

def test_envoltorio_solo_hace_exec_de_bastionlx():
    texto = (RAIZ / "despliegue" / "bastionlx-env").read_text()
    codigo = [l.strip() for l in texto.splitlines() if l.strip() and not l.strip().startswith("#")]
    assert "PROGRAMA=/opt/bastionlx/bin/bastionlx" in codigo
    assert codigo[-1] == 'exec "$PROGRAMA" "$@"' and sum(l.startswith("exec ") for l in codigo) == 1
    palabras = "|".join(map(re.escape, autenticador.CON_SESION))
    assert not re.search(rf"\b({palabras})\b", "\n".join(codigo))  # no lanza ningun subcomando por si mismo
    assert not any(re.match(r"(sudo|su|bastionlx|\$PROGRAMA)\b", l) for l in codigo[:-1])


@pytest.mark.parametrize("cmd", CMDS)
def test_por_el_envoltorio_sin_sesion_queda_negado(s, espia, cmd):
    """`sudo bastionlx-env CMD ...` acaba en `bastionlx CMD ...` con el entorno de sudo (SUDO_UID, SUDO_TTY)."""
    s.crear()
    r = s.run(*argv_de(cmd), env=env_sudo(extra={"SUDO_COMMAND": "/opt/bastionlx/bin/bastionlx-env " + cmd}))
    assert r.codigo == 1 and r.err == MSG and espia.llamadas == []


# ---------------------------------------------------------------- modo token

def nuevo_token(s):
    r = s.login_token()
    assert r.codigo == 0
    return r.out.strip()


@pytest.mark.parametrize("cmd", CMDS_TOKEN)
def test_token_valido_funciona(s, espia, cmd):
    s.crear()
    token = nuevo_token(s)
    s.avanzar(30)
    r = s.run(*argv_de(cmd, "--token-stdin"), lineas=[token], env=env_sudo(None))
    assert r.codigo == 0 and r.err == "" and len(espia.llamadas) == 1
    assert espia.llamadas[0][1].modo == "token" and token not in r.out + r.err
    assert rechazos(s) == []


@pytest.mark.parametrize("cmd", CMDS_TOKEN)
def test_token_incorrecto_vacio_caducado_o_de_otro_usuario_se_niega(s, espia, cmd):
    s.crear()
    token = nuevo_token(s)
    otro, _ = sesiones.crear_sesion_token(s.con(), "ana", 1001, s.t)
    for linea, avance in (("x" * 43, 0), ("", 0), ("   ", 0), (token[:-1] + ("A" if token[-1] != "A" else "B"), 0),
                          (otro, 0), (token, 901)):
        s.avanzar(avance)
        r = s.run(*argv_de(cmd, "--token-stdin"), lineas=[linea], env=env_sudo(None))
        assert r.codigo == 1 and r.err == MSG and espia.llamadas == [], (cmd, linea)
        assert token not in r.err and otro not in r.err
    assert "motivo=sin sesion" in rechazos(s)[0]["detalle"] and "modo token" in rechazos(s)[0]["detalle"]
    assert len(rechazos(s)) == 2 and "motivo=caducada" in rechazos(s)[1]["detalle"]  # el ultimo, 15 min despues
    assert len(s.eventos("SESION-EXPIRADA")) == 1


@pytest.mark.parametrize("cmd", CMDS)
def test_sin_token_stdin_y_sin_terminal_se_niega(s, espia, cmd):
    s.crear()
    nuevo_token(s)
    r = s.run(*argv_de(cmd), secretos=[PW, PW2, PW2], lineas=["x" * 43], env=env_sudo(None))
    assert r.codigo == 1 and r.err == MSG and espia.llamadas == [] and r.entrada.pedidos == 0
    assert "sin terminal" in rechazos(s)[0]["detalle"]


def test_token_stdin_sin_entrada_se_niega(s, espia):
    s.crear()
    r = s.run("show", "--token-stdin", lineas=[], env=env_sudo(None))
    assert r.codigo == 1 and r.err == MSG and espia.llamadas == []


def test_token_stdin_con_sesion_cli_abierta_no_vale_sin_token(s, espia):
    """Con --token-stdin solo cuenta el token: una sesion de terminal abierta no se usa."""
    s.crear()
    s.login()
    r = s.run("show", "--token-stdin", lineas=["x" * 43])
    assert r.codigo == 1 and r.err == MSG and espia.llamadas == []


def test_token_logout_y_sesion_reales(s):
    s.crear()
    token = nuevo_token(s)
    r = s.run("sesion", "--token-stdin", lineas=[token], env=env_sudo(None))
    assert r.codigo == 0 and "modo: token" in r.out
    r = s.run("logout", "--token-stdin", lineas=[token], env=env_sudo(None))
    assert r.codigo == 0
    r = s.run("show", "--token-stdin", lineas=[token], env=env_sudo(None))
    assert r.codigo == 1 and r.err == MSG


# ---------------------------------------------------------------- sesion restringida

@pytest.mark.parametrize("cmd", CMDS)
def test_sesion_restringida_solo_permite_logout_sesion_y_cambiar_clave(s, espia, cmd):
    s.crear(debe_cambiar=True)
    s.login()
    s.avanzar(30)
    r = s.run(*argv_de(cmd), secretos=[PW, PW2, PW2])
    if cmd in ("logout", "sesion", "cambiar-clave"):
        assert r.codigo == 0 and r.err == "" and len(espia.llamadas) == 1 and rechazos(s) == []
        assert espia.llamadas[0][1].sesion.restringida is True
    else:
        assert r.codigo == 1 and r.err == MSG_RESTRINGIDA and espia.llamadas == [] and r.entrada.pedidos == 0
        ev = rechazos(s)
        assert len(ev) == 1 and ev[0]["severidad"] == "sospechoso" and "motivo=restringida" in ev[0]["detalle"]
        assert f"comando={cmd}" in ev[0]["detalle"] and len(s.alertas_de("SESION-RECHAZADA")) == 1


def test_restringida_totp_reiniciar_real_niega_con_el_mensaje_de_la_puerta(s):
    s.crear(debe_cambiar=True)
    s.login()
    s.avanzar(30)
    antes = (s.dir / "admin1.cred").read_bytes()
    r = s.run("totp-reiniciar", secretos=[PW, s.codigo()])
    assert r.codigo == 1 and r.err == MSG_RESTRINGIDA and r.entrada.pedidos == 0
    assert (s.dir / "admin1.cred").read_bytes() == antes


def test_tras_cambiar_clave_un_login_nuevo_da_sesion_normal_y_todo_funciona(s):
    s.crear(debe_cambiar=True)
    s.login()
    assert s.run("show").err == MSG_RESTRINGIDA
    r = s.run("cambiar-clave", secretos=[PW, PW2, PW2])
    assert r.codigo == 0 and s.n_sesiones() == 0
    assert s.run("show").err == MSG  # las sesiones se cerraron
    s.avanzar(30)
    assert s.login(pw=PW2).codigo == 0 and s.sesion_cli().sesion.restringida is False
    for argv in (["show", "hallazgos"], ["sesion"], ["revisar"]):
        assert s.run(*argv).codigo == 0, argv
    assert rechazos(s)[-1]["regla"] == "SESION-RECHAZADA"


def test_restringida_por_token(s):
    s.crear(debe_cambiar=True)
    token = nuevo_token(s)
    r = s.run("show", "--token-stdin", lineas=[token], env=env_sudo(None))
    assert r.codigo == 1 and r.err == MSG_RESTRINGIDA and "modo token" in rechazos(s)[0]["detalle"]
    assert s.run("sesion", "--token-stdin", lineas=[token], env=env_sudo(None)).codigo == 0


# ---------------------------------------------------------------- limite de SESION-RECHAZADA

def uid_ana():
    return env_sudo(miembros=("admin1", "ana"), extra={"SUDO_UID": "1001", "SUDO_USER": "ana"})


def test_limite_una_entrada_y_una_alerta_pero_todos_se_rechazan(s, espia):
    s.crear()
    for _ in range(5):
        r = s.run("show")
        assert r.codigo == 1 and r.err == MSG
        s.avanzar(10)
    assert espia.llamadas == [] and len(rechazos(s)) == 1 and len(s.alertas_de("SESION-RECHAZADA")) == 1


def test_limite_pasados_5_minutos_vuelve_a_auditar(s):
    s.crear()
    s.run("show")
    s.avanzar(299)
    s.run("show")
    assert len(rechazos(s)) == 1
    s.avanzar(1)
    s.run("show")
    assert len(rechazos(s)) == 2 and len(s.alertas_de("SESION-RECHAZADA")) == 2
    s.run("show")
    assert len(rechazos(s)) == 2


def test_limite_por_uid(s):
    s.crear()
    s.run("show")
    s.run("show")
    r = s.run("show", env=uid_ana())
    assert r.codigo == 1 and r.err == MSG
    ev = rechazos(s)
    assert len(ev) == 2 and "uid=1500" in ev[0]["detalle"] and "uid=1001" in ev[1]["detalle"]
    s.run("show", env=uid_ana())
    assert len(rechazos(s)) == 2


def test_limite_con_reloj_que_retrocede(s):
    s.crear()
    s.avanzar(1000)
    s.run("show")
    s.t = T0  # el reloj retrocede: ultimo > ahora
    s.run("show")
    assert len(rechazos(s)) == 2
    s.avanzar(10)
    s.run("show")
    assert len(rechazos(s)) == 2  # la hora nueva se anoto: vuelve a limitarse


def test_tabla_no_disponible_niega_y_audita_sin_limitar(s, espia):
    s.crear()
    con = s.con()
    con.execute("DROP TABLE rechazos_sesion")
    con.execute("CREATE TABLE rechazos_sesion (x)")  # existe pero inutilizable
    con.commit()
    for _ in range(3):
        r = s.run("show")
        assert r.codigo == 1 and r.err == MSG
    assert espia.llamadas == [] and len(rechazos(s)) == 3 and len(s.alertas_de("SESION-RECHAZADA")) == 3


def test_fila_del_limite_corrupta_audita_y_se_repara(s):
    s.crear()
    con = s.con()
    con.execute("INSERT INTO rechazos_sesion (uid, ultimo) VALUES (1500, 'basura')")
    con.commit()
    s.run("show")
    s.run("show")
    assert len(rechazos(s)) == 1
    assert s.con().execute("SELECT ultimo FROM rechazos_sesion WHERE uid = 1500").fetchone()[0] == float(T0)


def test_migracion_de_una_base_sin_la_tabla(tmp_path):
    ruta = str(tmp_path / "vieja.db")
    con = store.abrir(ruta)
    snap = store.guardar_snapshot(con, "baseline", {"usuarios": {}})
    con.execute("DROP TABLE rechazos_sesion")
    con.commit()
    con.close()
    con = store.abrir(ruta)  # la tabla se anade sin perder datos
    assert con.execute("SELECT COUNT(*) FROM rechazos_sesion").fetchone()[0] == 0
    assert store.ultima_baseline(con) == {"usuarios": {}} and con.execute("SELECT id FROM snapshots").fetchone()[0] == snap
    assert store.rechazo_a_auditar(con, 7, 100.0) is True
    assert store.rechazo_a_auditar(con, 7, 150.0) is False
    assert store.rechazo_a_auditar(con, 7, 400.0) is True


@pytest.mark.parametrize("uid,ahora", [("1", 1.0), (1, float("nan")), (1, float("inf")), (1, "x"), (True, 1.0)])
def test_rechazo_a_auditar_parametros_invalidos(tmp_path, uid, ahora):
    con = store.abrir(str(tmp_path / "x.db"))
    with pytest.raises(store.ErrorEstadoAuth):
        store.rechazo_a_auditar(con, uid, ahora)


# ---------------------------------------------------------------- un solo uso de la sesion por comando

def contar(monkeypatch, nombre):
    llamadas = []
    original = getattr(sesiones, nombre)

    def envuelta(*a, **k):
        llamadas.append(1)
        return original(*a, **k)

    monkeypatch.setattr(sesiones, nombre, envuelta)
    return llamadas


def ultima_actividad(s):
    return s.con().execute("SELECT ultima_actividad FROM sesiones").fetchone()[0]


@pytest.mark.parametrize("argv", [["show", "hallazgos"], ["sesion"], ["logout", "--todas"], ["cambiar-clave"],
                                  ["totp-reiniciar"]])
def test_la_sesion_se_evalua_una_sola_vez_por_comando(s, monkeypatch, argv):
    s.crear()
    s.login()
    s.avanzar(600)
    llamadas = contar(monkeypatch, "validar_sesion_cli")
    s.run(*argv, secretos=[PW, PW2, PW2])
    assert len(llamadas) == 1


def test_la_validacion_renueva_la_inactividad_exactamente_una_vez(s, monkeypatch):
    s.crear()
    s.login()
    assert ultima_actividad(s) == T0
    s.avanzar(600)
    escrituras = []
    original = sesiones._evaluar

    def vigilada(con, sesion, ahora, inactividad, maximo):
        escrituras.append(ahora)
        return original(con, sesion, ahora, inactividad, maximo)

    monkeypatch.setattr(sesiones, "_evaluar", vigilada)
    assert s.run("show", "hallazgos").codigo == 0
    assert escrituras == [T0 + 600] and ultima_actividad(s) == T0 + 600


def test_token_se_lee_y_evalua_una_sola_vez(s, monkeypatch):
    s.crear()
    token = nuevo_token(s)
    llamadas = contar(monkeypatch, "validar_sesion_token")
    r = s.run("sesion", "--token-stdin", lineas=[token], env=env_sudo(None))
    assert r.codigo == 0 and len(llamadas) == 1 and r.entrada.lineas == []


def test_comando_denegado_por_la_puerta_no_toca_la_sesion_de_otra_terminal(s):
    s.crear()
    s.login()
    s.avanzar(300)
    s.run("show", env=env_sudo(TTY2))
    assert ultima_actividad(s) == T0


# ---------------------------------------------------------------- reloj despues de la entrada

class EntradaConLineasVivas(EntradaFalsa):
    """Como EntradaFalsa pero las lineas tambien pueden ser callables (para avanzar el reloj al teclear)."""

    def leer_linea(self):
        self.prompts.append("<linea>")
        v = self.lineas.pop(0)
        return v() if callable(v) else v


def tardio(s, valor, segundos=60):
    """Respuesta que tarda `segundos` en teclearse: avanza el reloj y calcula el valor con la hora de ENTONCES."""
    def f():
        s.avanzar(segundos)
        return valor() if callable(valor) else valor
    return f


def test_login_verifica_con_la_hora_posterior_a_la_entrada(s):
    s.crear()
    r = s.run("login", secretos=[PW, tardio(s, lambda: s.codigo())])
    assert r.codigo == 0
    assert s.con().execute("SELECT creada FROM sesiones").fetchone()[0] == T0 + 60
    assert s.estado_auth()["ultimo_paso_totp"] == totp_paso(s.t)


def totp_paso(t):
    return totp.contador_en(t)


def test_login_con_el_codigo_de_antes_de_teclear_ya_no_vale(s):
    s.crear()
    viejo = s.codigo()
    r = s.run("login", secretos=[PW, tardio(s, viejo)])  # tardo 60 s: el codigo de la hora anterior caduco
    assert r.codigo == 1 and r.err == "Error: credenciales incorrectas\n"


def test_login_token_verifica_con_la_hora_posterior(s, monkeypatch):
    s.crear()
    entrada = EntradaConLineasVivas(lineas=[PW, tardio(s, lambda: s.codigo())])
    monkeypatch.setattr(cli, "_entrada", lambda: entrada)
    monkeypatch.setattr(cli, "_entorno_roles", lambda: env_sudo(None))
    assert cli.main(["login", "--token"]) == 0
    assert s.con().execute("SELECT creada FROM sesiones").fetchone()[0] == T0 + 60


def test_totp_reiniciar_verifica_con_la_hora_posterior(s):
    s.crear()
    s.login()
    s.avanzar(30)
    r = s.run("totp-reiniciar", secretos=[PW, tardio(s, lambda: s.codigo(), 90), s.codigo_nuevo()])
    assert r.codigo == 0 and s.cred().secreto != SECRETO and s.n_sesiones() == 0


def test_cambiar_clave_calcula_el_bloqueo_con_la_hora_posterior(s):
    s.crear()
    s.login()
    for _ in range(3):
        s.avanzar(30)
        r = s.run("cambiar-clave", secretos=[tardio(s, "mala", 100), PW2, PW2])
        assert r.codigo == 1
    est = s.estado_auth()
    assert est["bloqueos"] == 1 and est["bloqueado_hasta"] == s.t + 300


def test_cambiar_clave_ok_usa_la_hora_de_despues(s):
    s.crear()
    s.login()
    s.avanzar(30)
    r = s.run("cambiar-clave", secretos=[PW, tardio(s, PW2), PW2])
    assert r.codigo == 0
    assert s.eventos("CLAVE-CAMBIADA")[0]["huella"].split(":")[2] == str(int(s.t))


def test_admin_alta_marca_con_la_hora_posterior_a_la_entrada(s):
    r = s.run("admin-alta", "admin1", secretos=[tardio(s, PW, 100), PW, s.codigo_nuevo()],
              env=env_root())
    assert r.codigo == 0
    assert s.cred().alta == datetime.fromtimestamp(s.t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert s.t == T0 + 100


# ---------------------------------------------------------------- el autenticador permisivo solo existe en los tests

def test_el_autenticador_permisivo_no_existe_en_src():
    for f in (RAIZ / "src").rglob("*.py"):
        assert not re.search(r"class\s+\w*(permisiv|falso|dummy|nulo)\w*|sin[_-]?auth|no[_-]?auth\b", f.read_text(), re.I), f
    codigo = (RAIZ / "src" / "bastionlx" / "bastionado" / "autenticador.py").read_text()
    assert "environ" not in codigo and "getenv" not in codigo  # la puerta no lee entorno para decidir nada
    assert [c for c in vars(autenticador).values() if inspect.isclass(c) and issubclass(c, autenticador.Autenticador)
            ] == [autenticador.Autenticador, autenticador.AutenticadorSesion]


def test_cli_sin_gancho_usa_el_autenticador_real(s):
    cfg = cli.config.Config()
    real = cli._autenticador(cfg, cli._entorno_roles())
    assert type(real) is autenticador.AutenticadorSesion
    assert list(inspect.signature(cli._autenticador).parameters) == ["cfg", "env"]  # sin parametro de desactivacion


@pytest.mark.parametrize("variable", ["BASTIONLX_SIN_AUTH", "BASTIONLX_NO_AUTH", "BASTIONLX_AUTH", "BASTIONLX_DEBUG",
                                      "BASTIONLX_PERMISIVO", "BASTIONLX_TEST", "PYTEST_CURRENT_TEST", "DEBUG"])
def test_ninguna_variable_de_entorno_desactiva_la_puerta(s, monkeypatch, espia, variable):
    s.crear()
    for valor in ("1", "0", "true", "off", "yes"):
        monkeypatch.setenv(variable, valor)
        r = s.run("show")
        assert r.codigo == 1 and r.err == MSG and espia.llamadas == []


@pytest.mark.parametrize("opcion", ["--sin-auth", "--no-auth", "--permisivo", "--debug"])
def test_ninguna_opcion_desactiva_la_puerta(s, espia, opcion):
    s.crear()
    for argv in ([opcion, "show"], ["show", opcion]):
        with pytest.raises(SystemExit) as e:
            cli.main(argv)
        assert e.value.code == 1
    assert espia.llamadas == []


def test_la_configuracion_no_tiene_nada_que_desactive_la_puerta():
    campos = " ".join(cli.config.Config.__dataclass_fields__)
    assert not re.search(r"auth|sesion|permis", campos, re.I)


# ---------------------------------------------------------------- secretos

def test_ningun_secreto_en_ficheros_ni_salidas(s):
    s.crear()
    s.login()
    s.avanzar(30)
    hash_ = s.cred().clave
    codigos = [s.codigo(d) for d in (-1, 0, 1)]
    token = nuevo_token(s)
    s.run("show")
    s.avanzar(30)
    s.run("logout", env=env_sudo(TTY2))  # rechazado
    s.run("show", "--token-stdin", lineas=["x" * 43], env=env_sudo(None))  # rechazado
    s.run("sesion", "--token-stdin", lineas=[token], env=env_sudo(None))
    s.run("totp-reiniciar", secretos=[PW, "000000"])
    s.run("cambiar-clave", secretos=[PW, PW2, PW2 + "x"])
    s.assert_sin([PW, PW2, SECRETO, hash_, token, *codigos])
    assert rechazos(s) and all(token not in str(e) for e in s.eventos())


def test_secretos_con_sesion_restringida_y_base_rota(s, monkeypatch):
    s.crear(debe_cambiar=True)
    token = nuevo_token(s)
    s.run("show", "--token-stdin", lineas=[token], env=env_sudo(None))
    (s.tmp / "t.db").write_bytes(b"basura" * 100)
    r = s.run("show", "--token-stdin", lineas=[token], env=env_sudo(None))
    assert r.codigo == 1 and token not in r.err and "basura" not in r.err
    s.assert_sin([PW, SECRETO, token])


# ---------------------------------------------------------------- un comando denegado no renueva la inactividad

def test_restringida_denegada_no_renueva_y_audita_igual(s, espia):
    s.crear(debe_cambiar=True)
    s.login()
    s.avanzar(600)
    r = s.run("show")
    assert r.codigo == 1 and r.err == MSG_RESTRINGIDA and espia.llamadas == []
    assert ultima_actividad(s) == T0
    ev = rechazos(s)
    assert len(ev) == 1 and "motivo=restringida" in ev[0]["detalle"] and "comando=show" in ev[0]["detalle"]


@pytest.mark.parametrize("cmd", ["logout", "sesion", "cambiar-clave"])
def test_restringida_con_comando_permitido_renueva_una_vez(s, espia, monkeypatch, cmd):
    s.crear(debe_cambiar=True)
    s.login()
    s.avanzar(600)
    llamadas = contar(monkeypatch, "renovar_sesion")
    assert s.run(*argv_de(cmd)).codigo == 0
    assert len(llamadas) == 1 and ultima_actividad(s) == T0 + 600
    assert espia.llamadas[0][1].sesion.ultima_actividad == T0 + 600


def test_normal_con_comando_permitido_renueva_una_vez(s, monkeypatch):
    s.crear()
    s.login()
    s.avanzar(600)
    llamadas = contar(monkeypatch, "renovar_sesion")
    assert s.run("sesion").codigo == 0
    assert len(llamadas) == 1 and ultima_actividad(s) == T0 + 600


def test_restringida_denegada_repetidamente_no_se_mantiene_viva(s, espia):
    s.crear(debe_cambiar=True)
    s.login()
    for _ in range(3):  # 3 x 5 min de comandos denegados
        s.avanzar(300)
        assert s.run("show").err == MSG_RESTRINGIDA
    assert ultima_actividad(s) == T0
    s.avanzar(1)  # 15 min y 1 s desde el login
    r = s.run("sesion")
    assert r.codigo == 1 and r.err == MSG and s.n_sesiones() == 0
    assert len(s.eventos("SESION-EXPIRADA")) == 1


def test_si_la_renovacion_falla_el_comando_se_niega(s, espia, monkeypatch):
    s.crear()
    s.login()
    s.avanzar(30)

    def bloqueada(*a, **k):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(sesiones, "renovar_sesion", bloqueada)
    r = s.run("show")
    assert r.codigo == 1 and r.err == f"Error: {auth_cmd.MSG_GENERICO}\n" and espia.llamadas == []
    assert ultima_actividad(s) == T0


@pytest.mark.parametrize("estado", ["inexistente", "caducada"])
def test_si_la_sesion_desaparece_entre_validar_y_renovar_se_niega(s, espia, monkeypatch, estado):
    s.crear()
    s.login()
    s.avanzar(30)
    monkeypatch.setattr(sesiones, "renovar_sesion", lambda *a, **k: sesiones.ResultadoSesion(estado))
    r = s.run("show")
    assert r.codigo == 1 and r.err == MSG and espia.llamadas == []
