"""Cuarentena de procesos (bloque 6): seleccion, senales con comprobacion de identidad, scan, liberar y terminar.
Todo con psutil, os.kill, rutas y reloj simulados (tmp_path y monkeypatch). Solo el ultimo grupo de tests
envia senales reales, y unicamente a un hijo `sleep` lanzado por el propio test."""
import copy
import json
import signal
import subprocess
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import psutil
import pytest

from bastionlx import cli, config, rutas
from bastionlx.alertas import auditlog
from bastionlx.baseline import store
from bastionlx.bastionado import cuarentena, ejecutor
from bastionlx.bastionado.roles import Admin
from bastionlx.bastionado.solicitudes import Solicitudes
from bastionlx.collectors import procesos as collector
from bastionlx.rules import motor
from conftest import entorno_admin
from test_admin_cli import NO_ADMIN
from test_cli import ESTADO, _fijar_estado
from test_ejecutor import ARGV, ADMIN, LogRoto, _entorno

PID_PROPIO = 5000


def proc(pid, exe="/tmp/x", ct=1000.0, ppid=700, nombre="x", borrado=False, cmdline=None, usuario="ana"):
    """Un proceso como lo devuelve el collector."""
    en_tmp = (exe or "").removesuffix(" (deleted)").startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))
    return {"pid": pid, "ppid": ppid, "nombre": nombre, "usuario": usuario, "exe": exe,
            "cmdline": cmdline or [exe or nombre], "exe_en_tmp": en_tmp,
            "exe_borrado": borrado or (exe or "").endswith(" (deleted)"), "create_time": ct}


class Falso:
    """psutil y os.kill simulados: tabla de procesos vivos y senales enviadas."""

    def __init__(self):
        self.vivos, self.senales, self.padres = {}, [], {}

    def alta(self, p):
        self.vivos[p["pid"]] = {"create_time": p["create_time"], "exe": p["exe"], "status": "running"}
        return p

    def info(self, pid):
        v = self.vivos.get(pid)
        return dict(v) if v else None

    def enviar(self, pid, sig):
        if pid not in self.vivos:
            raise ProcessLookupError(pid)
        self.senales.append((pid, sig))
        if sig == signal.SIGSTOP:
            self.vivos[pid]["status"] = "stopped"
        elif sig == signal.SIGCONT:
            self.vivos[pid]["status"] = "running"
        elif sig == signal.SIGKILL:
            del self.vivos[pid]

    def sistema(self):
        return cuarentena.Sistema(info=self.info, ppid=self.padres.get, enviar=self.enviar,
                                  reloj=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc))


def cfg(**kw):
    return config.Config(cuarentena_activa=True, **kw)


# --- seleccion (pura) ----------------------------------------------------------------------------

def pids(sel):
    return [p["pid"] for p, _ in sel[0]]


def test_tmp_se_selecciona_con_su_regla():
    sel = cuarentena.seleccionar([proc(10, "/tmp/a"), proc(11, "/dev/shm/b"), proc(12, "/var/tmp/c")],
                                 cfg(), set(), PID_PROPIO)
    assert pids(sel) == [10, 11, 12] and {r for _, r in sel[0]} == {"PROC-EXE-TMP"}


@pytest.mark.parametrize("exe", ["/usr/sbin/cron (deleted)", "/opt/app/bin/x (deleted)", "/lib/systemd/x (deleted)",
                                 "/lib64/ld.so (deleted)", "/bin/sh (deleted)", "/sbin/init (deleted)",
                                 "/snap/core/1/x (deleted)", "/usr (deleted)"])
def test_borrado_bajo_directorios_del_sistema_no_se_suspende(exe):
    a_suspender, omitidos = cuarentena.seleccionar([proc(10, exe)], cfg(), set(), PID_PROPIO)
    assert a_suspender == [] and omitidos[0][1] == "ruta borrada en directorio del sistema"


@pytest.mark.parametrize("exe", ["/home/ana/x (deleted)", "/root/.cache/x (deleted)", "/usr2/x (deleted)",
                                 "/optimus/x (deleted)", "/srv/web/x (deleted)"])
def test_borrado_fuera_de_directorios_del_sistema_se_suspende(exe):
    sel = cuarentena.seleccionar([proc(10, exe)], cfg(), set(), PID_PROPIO)
    assert pids(sel) == [10] and sel[0][0][1] == "PROC-EXE-BORRADO"


def test_borrado_en_tmp_es_tmp():
    sel = cuarentena.seleccionar([proc(10, "/tmp/z (deleted)")], cfg(), set(), PID_PROPIO)
    assert sel[0][0][1] == "PROC-EXE-TMP"


def test_exclusiones():
    lista = [
        proc(1, "/tmp/init", ppid=0),                              # PID 1
        proc(2, "/tmp/kthreadd", ppid=0),                          # pid 2
        proc(30, "/tmp/kworker", ppid=2),                          # hilo del kernel (ppid 2)
        proc(31, None, ppid=700) | {"exe_en_tmp": True},           # sin exe
        proc(40, "/tmp/sudo"), proc(41, "/tmp/shell"),             # ancestros
        proc(PID_PROPIO, "/tmp/bastionlx", ppid=40),               # el propio bastionlx
        proc(50, "/tmp/hijo", ppid=PID_PROPIO),                    # descendiente
        proc(51, "/tmp/nieto", ppid=50),                           # descendiente de un descendiente
        proc(60, "/tmp/d", nombre="sshd"), proc(61, "/tmp/sshd-session", nombre="x"),
        proc(62, "/tmp/e", nombre="sshd-session"),
        proc(70, "/tmp/valido"),
    ]
    a_suspender, omitidos = cuarentena.seleccionar(lista, cfg(), {40, 41}, PID_PROPIO)
    assert [p["pid"] for p, _ in a_suspender] == [70]
    motivos = {p["pid"]: m for p, m in omitidos}
    assert set(motivos) == {1, 2, 30, 31, 40, 41, PID_PROPIO, 50, 51, 60, 61, 62}
    assert motivos[1].endswith("PID 1") and "kernel" in motivos[30] and "ancestro" in motivos[40]
    assert "descendiente" in motivos[51] and motivos[60].endswith("sshd") and motivos[62].endswith("sshd")


def test_tope_por_defecto_5_y_omitidos():
    lista = [proc(100 + i, f"/tmp/p{i}") for i in range(8)]
    a_suspender, omitidos = cuarentena.seleccionar(lista, config.Config(cuarentena_activa=True), set(), PID_PROPIO)
    assert len(a_suspender) == 5 and [p["pid"] for p, _ in omitidos] == [105, 106, 107]
    assert {m for _, m in omitidos} == {cuarentena.MOTIVO_TOPE}


def test_tope_configurable_y_omitir_no_cuenta():
    lista = [proc(100 + i, f"/tmp/p{i}") for i in range(4)]
    sel = cuarentena.seleccionar(lista, cfg(cuarentena_tope_por_scan=2), set(), PID_PROPIO, omitir={100})
    assert pids(sel) == [101, 102] and [p["pid"] for p, _ in sel[1]] == [103]


# --- identidad y senales (psutil y kill simulados) -----------------------------------------------

def datos(p, regla="PROC-EXE-TMP"):
    return cuarentena.datos_de(p, regla)


def test_suspender_liberar_terminar_envian_su_senal():
    f, p = Falso(), proc(10)
    f.alta(p)
    d = datos(p)
    assert cuarentena.suspender(d, f.sistema()).ok and f.vivos[10]["status"] == "stopped"
    assert cuarentena.liberar(d, f.sistema()).ok and f.vivos[10]["status"] == "running"
    a = cuarentena.terminar(d, f.sistema())
    assert a.ok and a.senal == "SIGKILL"
    assert f.senales == [(10, signal.SIGSTOP), (10, signal.SIGCONT), (10, signal.SIGKILL)]


def test_proceso_ya_parado_no_recibe_otra_senal():
    f, p = Falso(), proc(10)
    f.alta(p)
    f.vivos[10]["status"] = "stopped"
    assert cuarentena.suspender(datos(p), f.sistema()).ok and f.senales == []


@pytest.mark.parametrize("f_cambio", ["create_time", "exe", "no_existe"])
@pytest.mark.parametrize("operacion", ["suspender", "liberar", "terminar"])
def test_pid_reutilizado_o_inexistente_no_envia_senal(f_cambio, operacion):
    f, p = Falso(), proc(10, ct=1000.0)
    f.alta(p)
    d = datos(p)
    if f_cambio == "create_time":
        f.vivos[10]["create_time"] = 1000.0 + 50
    elif f_cambio == "exe":
        f.vivos[10]["exe"] = "/usr/bin/otro"
    else:
        del f.vivos[10]
    a = getattr(cuarentena, operacion)(d, f.sistema())
    assert not a.ok and f.senales == []
    assert "no existe" in a.motivo or "no es el mismo proceso" in a.motivo


def test_tolerancia_pequena_de_create_time():
    f, p = Falso(), proc(10, ct=1000.0)
    f.alta(p)
    f.vivos[10]["create_time"] = 1000.4
    assert cuarentena.suspender(datos(p), f.sistema()).ok


def test_info_sin_datos_legibles_no_envia_senal():
    f, p = Falso(), proc(10)
    f.alta(p)
    f.vivos[10].update(create_time=None, exe=None)
    assert not cuarentena.suspender(datos(p), f.sistema()).ok and f.senales == []


def test_ancestros_de():
    f = Falso()
    f.padres = {PID_PROPIO: 40, 40: 41, 41: 1, 1: 0}
    assert cuarentena.ancestros_de(PID_PROPIO, f.sistema()) == {40, 41, 1}
    f.padres = {PID_PROPIO: 40, 40: 41, 41: 40}  # ciclo imposible: no se cuelga
    assert cuarentena.ancestros_de(PID_PROPIO, f.sistema()) == {40, 41}


# --- scan por el CLI -----------------------------------------------------------------------------

@pytest.fixture
def mundo(tmp_path, monkeypatch):
    """CLI con baseline limpia, catalogo/notificadores simulados, estado publico capturado y un Falso."""
    lotes, estados = [], []
    f = Falso()
    monkeypatch.setattr(cli.catalogo, "entorno_real", lambda grupo: _entorno())
    monkeypatch.setattr(cli, "_crear_notificadores",
                        lambda c, syslog: [("fake", SimpleNamespace(enviar_lote=lotes.extend))])
    monkeypatch.setattr(cli.buzon, "escribir_estado", lambda uid, regs, chown=None: estados.append(uid))
    monkeypatch.setattr(cli, "_sistema_procesos", f.sistema)
    monkeypatch.setattr(cli.os, "getpid", lambda: PID_PROPIO)
    _fijar_estado(monkeypatch, ESTADO)
    assert cli.main(["init-baseline"]) == 0

    def activar(texto="[cuarentena]\nactiva = true\n"):
        ruta = tmp_path / "c.toml"
        ruta.write_text(texto)
        monkeypatch.setattr(rutas, "CONFIG", str(ruta))

    def con_procesos(*procesos, vivos=True):
        nuevo = copy.deepcopy(ESTADO)
        nuevo["procesos"]["procesos"] += list(procesos)
        _fijar_estado(monkeypatch, nuevo)
        if vivos:
            for p in procesos:
                f.alta(p)

    return SimpleNamespace(f=f, lotes=lotes, estados=estados, activar=activar, con_procesos=con_procesos)


def solicitudes():
    return Solicitudes(rutas.DB).listar()


def reglas_log():
    try:
        return [json.loads(l)["hallazgo"]["regla"] for l in open(rutas.LOG)]
    except FileNotFoundError:
        return []


def entradas_log():
    return [json.loads(l)["hallazgo"] for l in open(rutas.LOG)]


def test_desactivada_por_defecto_no_hace_nada(mundo, capsys):
    mundo.con_procesos(proc(10))  # sin config
    assert cli.main(["scan"]) == 2
    assert mundo.f.senales == [] and solicitudes() == []
    assert "PROCESO-SUSPENDIDO" not in reglas_log() and "Cuarentena" not in capsys.readouterr().out


@pytest.mark.parametrize("texto", ["[cuarentena]\nactiva = false\n", "[cuarentena]\ntope_por_scan = 3\n", "[alertas]\nemail = false\n"])
def test_desactivada_explicitamente_o_sin_clave(mundo, texto):
    mundo.activar(texto)
    mundo.con_procesos(proc(10))
    assert cli.main(["scan"]) == 2
    assert mundo.f.senales == [] and solicitudes() == []


def test_tmp_se_suspende_y_crea_solicitud_por_pid(mundo, capsys):
    mundo.activar()
    mundo.con_procesos(proc(10, "/tmp/minero", ct=1234.5, nombre="minero", cmdline=["/tmp/minero", "-o", "pool"]))
    assert cli.main(["scan"]) == 2  # el codigo de salida lo siguen dando las reglas, no la cuarentena
    assert mundo.f.senales == [(10, signal.SIGSTOP)] and mundo.f.vivos[10]["status"] == "stopped"
    [s] = solicitudes()
    assert (s["tipo"], s["solicitante_uid"], s["solicitante_nombre"], s["argv"], s["estado"]) == \
        ("proceso", 0, "sistema", None, "pendiente")
    assert s["severidad"] == "sospechoso" and s["hash_argv"] is None
    assert s["efecto"]["proceso"] == {"pid": 10, "nombre": "minero", "exe": "/tmp/minero", "usuario": "ana",
                                      "cmdline": "/tmp/minero -o pool", "create_time": 1234.5, "regla": "PROC-EXE-TMP"}
    [h] = [h for h in entradas_log() if h["regla"] == "PROCESO-SUSPENDIDO"]
    assert h["severidad"] == "sospechoso" and h["hash_solicitud"] == cuarentena.hash_solicitud(s)
    assert "pid=10" in h["detalle"] and "exe=/tmp/minero" in h["detalle"] and "usuario=ana" in h["detalle"]
    assert h["hash_solicitud"] in h["detalle"]
    assert "PROCESO-SUSPENDIDO" in [x["regla"] for x in mundo.lotes]
    assert "Cuarentena: 1 suspendido(s)" in capsys.readouterr().out
    assert auditlog.verificar(rutas.LOG)[0]


def test_borrado_bajo_usr_no_suspende_y_bajo_home_si(mundo):
    mundo.activar()
    mundo.con_procesos(proc(10, "/usr/sbin/cron (deleted)"), proc(11, "/opt/x/y (deleted)"),
                       proc(12, "/home/ana/m (deleted)"), proc(13, "/tmp/q (deleted)"))
    assert cli.main(["scan"]) == 2
    assert [p for p, _ in mundo.f.senales] == [12, 13]
    assert sorted(s["efecto"]["proceso"]["pid"] for s in solicitudes()) == [12, 13]


def test_exclusiones_en_scan(mundo):
    mundo.activar()
    mundo.f.padres = {PID_PROPIO: 40, 40: 41}
    mundo.con_procesos(proc(1, "/tmp/init", ppid=0), proc(30, "/tmp/kw", ppid=2), proc(40, "/tmp/sudo"),
                       proc(41, "/tmp/sh"), proc(50, "/tmp/hijo", ppid=PID_PROPIO), proc(60, "/tmp/sshd", nombre="sshd"),
                       proc(70, "/tmp/ok"))
    cli.main(["scan"])
    assert mundo.f.senales == [(70, signal.SIGSTOP)]


def test_tope_5_y_alerta_agregada(mundo, capsys):
    mundo.activar()
    mundo.con_procesos(*[proc(100 + i, f"/tmp/p{i}", nombre="evil\x1b[31m" + str(i)) for i in range(8)])
    cli.main(["scan"])
    assert [p for p, _ in mundo.f.senales] == [100, 101, 102, 103, 104]
    topes = [h for h in entradas_log() if h["regla"] == "PROCESO-CUARENTENA-TOPE"]
    assert len(topes) == 1 and "3 proceso(s)" in topes[0]["detalle"] and "105, 106, 107" in topes[0]["detalle"]
    assert "evil" not in topes[0]["detalle"] and "\x1b" not in topes[0]["detalle"]
    assert len(solicitudes()) == 5
    assert [h["regla"] for h in mundo.lotes].count("PROCESO-CUARENTENA-TOPE") == 1
    assert "3 por encima del tope" in capsys.readouterr().out


def test_tope_configurable(mundo):
    mundo.activar("[cuarentena]\nactiva = true\ntope_por_scan = 2\n")
    mundo.con_procesos(*[proc(100 + i, f"/tmp/p{i}") for i in range(4)])
    cli.main(["scan"])
    assert len(mundo.f.senales) == 2


def test_pid_reutilizado_entre_scan_y_senal_deja_fallida(mundo, capsys):
    mundo.activar()
    p = proc(10, ct=1000.0)
    mundo.con_procesos(p, vivos=False)
    mundo.f.alta(proc(10, "/tmp/x", ct=2000.0))  # otro proceso con el mismo pid
    cli.main(["scan"])
    assert mundo.f.senales == []
    [s] = solicitudes()
    assert s["estado"] == "fallida" and "create_time distinto" in json.loads(s["resultado"])["error"]
    assert "PROCESO-CUARENTENA-FALLIDA" in reglas_log() and "PROCESO-CUARENTENA-FALLIDA" in [h["regla"] for h in mundo.lotes]


def test_proceso_que_ya_no_existe(mundo):
    mundo.activar()
    mundo.con_procesos(proc(10), vivos=False)
    cli.main(["scan"])
    [s] = solicitudes()
    assert mundo.f.senales == [] and s["estado"] == "fallida" and "ya no existe" in json.loads(s["resultado"])["error"]


def test_idempotencia_dos_scan_una_solicitud_y_una_senal(mundo):
    mundo.activar()
    mundo.con_procesos(proc(10))
    cli.main(["scan"])
    cli.main(["scan"])
    assert len(solicitudes()) == 1 and mundo.f.senales == [(10, signal.SIGSTOP)]
    assert reglas_log().count("PROCESO-SUSPENDIDO") == 1


def test_idempotencia_tras_liberar_no_vuelve_a_parar(mundo):
    mundo.activar()
    mundo.con_procesos(proc(10))
    cli.main(["scan"])
    assert cli.main(["liberar", "1"]) == 0
    cli.main(["scan"])
    assert len(solicitudes()) == 1 and mundo.f.senales == [(10, signal.SIGSTOP), (10, signal.SIGCONT)]


def test_proceso_ya_parado_no_crea_solicitud(mundo):
    mundo.activar()
    mundo.con_procesos(proc(10))
    mundo.f.vivos[10]["status"] = "stopped"
    cli.main(["scan"])
    assert solicitudes() == [] and mundo.f.senales == []


def test_mismo_pid_con_otro_create_time_es_otro_proceso(mundo):
    mundo.activar()
    mundo.con_procesos(proc(10, ct=1000.0))
    cli.main(["scan"])
    mundo.f.vivos.clear()
    mundo.con_procesos(proc(10, ct=9000.0))
    cli.main(["scan"])
    assert len(solicitudes()) == 2 and mundo.f.senales == [(10, signal.SIGSTOP)] * 2


def test_fail_closed_en_scan_sin_auditoria_no_suspende_y_reintenta(mundo, monkeypatch, capsys, tmp_path):
    mundo.activar()
    mundo.con_procesos(proc(10))
    buena = rutas.LOG
    monkeypatch.setattr(rutas, "LOG", str(tmp_path / "no-existe" / "a.log"))
    cli.main(["scan"])
    assert mundo.f.senales == [] and "no se suspende" in capsys.readouterr().err
    [s] = solicitudes()
    assert s["estado"] == "pendiente"
    monkeypatch.setattr(rutas, "LOG", buena)
    cli.main(["scan"])  # el log vuelve: se suspende con la misma solicitud
    assert mundo.f.senales == [(10, signal.SIGSTOP)] and len(solicitudes()) == 1


# --- liberar y terminar --------------------------------------------------------------------------

def suspendido(mundo, **kw):
    mundo.activar()
    mundo.con_procesos(proc(10, **kw))
    cli.main(["scan"])
    mundo.estados.clear()
    mundo.lotes.clear()
    return 1


@pytest.mark.parametrize("cmd,sig,regla", [("liberar", signal.SIGCONT, "PROCESO-LIBERADO"),
                                           ("terminar", signal.SIGKILL, "PROCESO-TERMINADO")])
def test_decidir_envia_la_senal_y_deja_ejecutada(mundo, capsys, cmd, sig, regla):
    i = suspendido(mundo)
    assert cli.main([cmd, str(i)]) == 0
    assert mundo.f.senales[-1] == (10, sig)
    s = Solicitudes(rutas.DB).obtener(i)
    assert s["estado"] == "ejecutada" and s["decidida_por"] == "admin1"
    assert json.loads(s["resultado"]) == {"accion": cmd, "pid": 10, "senal": sig.name}
    assert reglas_log()[-2:] == [regla, regla]  # antes de actuar y al terminar
    assert mundo.estados == [0]
    assert cli.main([cmd, str(i)]) == 1  # ya no esta pendiente
    assert "pendiente" in capsys.readouterr().err and len(mundo.f.senales) <= 2


@pytest.mark.parametrize("cmd", ["liberar", "terminar"])
def test_decidir_con_pid_reutilizado_sale_7_sin_senal(mundo, capsys, cmd):
    i = suspendido(mundo)
    mundo.f.vivos[10]["create_time"] = 77777.0
    assert cli.main([cmd, str(i)]) == 7
    assert mundo.f.senales == [(10, signal.SIGSTOP)]
    s = Solicitudes(rutas.DB).obtener(i)
    assert s["estado"] == "fallida" and "reutilizacion de PID" in json.loads(s["resultado"])["error"]
    assert "PROCESO-CUARENTENA-FALLIDA" in reglas_log() and "PROCESO-CUARENTENA-FALLIDA" in [h["regla"] for h in mundo.lotes]
    assert "fallida" in capsys.readouterr().err and mundo.estados == [0]


@pytest.mark.parametrize("cmd", ["liberar", "terminar"])
def test_decidir_con_proceso_desaparecido_sale_7(mundo, cmd):
    i = suspendido(mundo)
    del mundo.f.vivos[10]
    assert cli.main([cmd, str(i)]) == 7
    assert Solicitudes(rutas.DB).obtener(i)["estado"] == "fallida"


@pytest.mark.parametrize("cmd", ["liberar", "terminar"])
def test_decidir_fail_closed_si_falla_la_auditoria(mundo, monkeypatch, tmp_path, capsys, cmd):
    i = suspendido(mundo)
    monkeypatch.setattr(rutas, "LOG", str(tmp_path / "no-existe" / "a.log"))
    assert cli.main([cmd, str(i)]) == 1
    assert mundo.f.senales == [(10, signal.SIGSTOP)]
    assert "no se pudo escribir el log de auditoria" in capsys.readouterr().err
    assert Solicitudes(rutas.DB).obtener(i)["estado"] == "pendiente"


@pytest.mark.parametrize("cmd", ["liberar", "terminar"])
def test_decidir_sobre_operacion_se_rechaza(mundo, capsys, cmd):
    mundo.activar()
    i = Solicitudes(rutas.DB).crear("operacion", 1000, "juan", "sospechoso", argv=list(ARGV))
    assert cli.main([cmd, str(i)]) == 1
    assert "aprobar o rechazar" in capsys.readouterr().err
    assert mundo.f.senales == [] and Solicitudes(rutas.DB).obtener(i)["estado"] == "pendiente"


@pytest.mark.parametrize("cmd", ["liberar", "terminar"])
def test_decidir_sobre_inexistente(mundo, capsys, cmd):
    assert cli.main([cmd, "99"]) == 1 and "no existe" in capsys.readouterr().err


@pytest.mark.parametrize("cmd", ["aprobar", "rechazar"])
def test_aprobar_y_rechazar_sobre_proceso_se_rechazan(mundo, capsys, cmd):
    i = suspendido(mundo)
    assert cli.main([cmd, str(i)]) == 1
    err = capsys.readouterr().err
    assert "liberar o terminar" in err and "proceso en cuarentena" in err
    s = Solicitudes(rutas.DB).obtener(i)
    assert s["estado"] == "pendiente" and mundo.f.senales == [(10, signal.SIGSTOP)]


@pytest.mark.parametrize("cmd", ["liberar", "terminar"])
@pytest.mark.parametrize("caso", NO_ADMIN, ids=list(NO_ADMIN))
def test_control_de_admin_en_liberar_y_terminar(mundo, monkeypatch, capsys, cmd, caso):
    i = suspendido(mundo)
    monkeypatch.setattr(cli, "_entorno_roles", lambda: entorno_admin(**NO_ADMIN[caso]))
    assert cli.main([cmd, str(i)]) == 1
    assert "no estas autorizado" in capsys.readouterr().err
    assert mundo.f.senales == [(10, signal.SIGSTOP)] and Solicitudes(rutas.DB).obtener(i)["estado"] == "pendiente"
    assert reglas_log()[-1] == "INTENTO-NO-AUTORIZADO"


def test_decidir_exige_un_admin_en_la_funcion():
    d = SimpleNamespace(sol=None)
    assert cuarentena.decidir(d, Falso().sistema(), 1, "root", "liberar").codigo == 1


def test_comandos_nuevos_fuera_de_la_zona_de_usuario():
    assert {"liberar", "terminar"} <= set(cli.ZONA_ADMIN)
    with pytest.raises(SystemExit) as e:
        cli.main(["liberar"])
    assert e.value.code == 1


def test_el_proceso_en_cuarentena_se_puede_decidir_pasados_mas_de_7_dias(mundo):
    i = suspendido(mundo)
    sol = Solicitudes(rutas.DB, reloj=lambda: datetime.now(timezone.utc) + timedelta(days=30))
    assert sol.obtener(i)["estado"] == "pendiente"  # no se rechaza sola
    assert sol.pasar_a_ejecutando(i, por="admin1")


# --- rechazar_vencidas ---------------------------------------------------------------------------

def test_rechazar_vencidas_ignora_proceso_y_rechaza_operacion(tmp_path):
    t = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
    sol = Solicitudes(str(tmp_path / "s.db"), reloj=lambda: t[0])
    op = sol.crear("operacion", 1000, "juan", "sospechoso", argv=list(ARGV))
    pr = sol.crear("proceso", 0, "sistema", "sospechoso", efecto={"proceso": {"pid": 1}})
    t[0] += timedelta(days=8)
    rechazadas = sol.rechazar_vencidas()
    assert [s["id"] for s in rechazadas] == [op]
    assert sol.obtener(op)["estado"] == "rechazada" and sol.obtener(op)["decidida_por"] == "sistema"
    assert sol.obtener(pr)["estado"] == "pendiente"
    assert sol.listar("pendiente")[0]["id"] == pr
    assert sol.pasar_a_ejecutando(pr, por="admin1")  # el proceso sigue pudiendo decidirse


def test_operacion_vencida_no_se_puede_aprobar_aunque_nadie_la_lea(tmp_path):
    t = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
    sol = Solicitudes(str(tmp_path / "s.db"), reloj=lambda: t[0])
    op = sol.crear("operacion", 1000, "juan", "sospechoso", argv=list(ARGV))
    t[0] += timedelta(days=8)
    assert not sol.pasar_a_ejecutando(op, por="admin1")


# --- texto saneado -------------------------------------------------------------------------------

def test_ver_y_pendientes_saneados_y_con_datos(mundo, capsys):
    mundo.activar()
    mundo.con_procesos(proc(10, "/tmp/mal\x1b[31mo", nombre="n\x1b]0;titulo\x07ombre", usuario="u\x00s",
                            cmdline=["/tmp/x", "A" * 1000, "\x1b[2Jborra\r\nlinea"]))
    cli.main(["scan"])
    capsys.readouterr()
    assert cli.main(["ver", "1"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x00" not in out and "\r" not in out
    for esperado in ("tipo:        proceso", "pid:         10", "nombre:      nombre", "regla:       PROC-EXE-TMP",
                     "usuario:     us", "hash:"):
        assert esperado in out
    cmdline = [l for l in out.splitlines() if l.startswith("cmdline:")][0]
    assert len(cmdline) < 230
    res = cli.buzon.Resultado()  # lo que imprime `pendientes` tras ingerir el buzon
    res.pendientes = Solicitudes(rutas.DB).listar("pendiente")
    out = cli.buzon.formatear(res)
    assert "\x1b" not in out and "proceso  pid=10 nombre=nombre" in out and "regla=PROC-EXE-TMP" in out
    # (el detalle de PROC-EXE-TMP lo genera el motor, que no se toca: aqui solo los textos de la cuarentena)
    propios = [h for h in entradas_log() + mundo.lotes if h["regla"].startswith("PROCESO-")]
    assert propios
    for texto in [h["detalle"] for h in propios]:
        assert not any(ord(c) < 32 or ord(c) == 127 for c in texto)
    assert len([h for h in entradas_log() if h["regla"] == "PROCESO-SUSPENDIDO"][0]["detalle"]) < 700


def test_ver_de_operacion_sigue_igual(mundo, capsys):
    i = Solicitudes(rutas.DB).crear("operacion", 1000, "juan", "sospechoso", argv=list(ARGV))
    assert cli.main(["ver", str(i)]) == 0
    out = capsys.readouterr().out
    assert "tipo:        operacion" in out and "argv:        /usr/sbin/usermod" in out


# --- configuracion -------------------------------------------------------------------------------

def _toml(tmp_path, texto):
    ruta = tmp_path / "cfg.toml"
    ruta.write_text(texto)
    return str(ruta)


def test_config_por_defecto_y_valida(tmp_path):
    c = config.cargar(_toml(tmp_path, ""))
    assert c.cuarentena_activa is False and c.cuarentena_tope_por_scan == 5
    c = config.cargar(_toml(tmp_path, "[cuarentena]\nactiva = true\ntope_por_scan = 2\n"))
    assert c.cuarentena_activa is True and c.cuarentena_tope_por_scan == 2


@pytest.mark.parametrize("texto", ['[cuarentena]\nactiva = "si"\n', "[cuarentena]\nactiva = 1\n",
                                   "[cuarentena]\ntope_por_scan = 0\n", "[cuarentena]\ntope_por_scan = -3\n",
                                   "[cuarentena]\ntope_por_scan = true\n", '[cuarentena]\ntope_por_scan = "5"\n',
                                   "[cuarentena]\ntope_por_scan = 2.5\n", "cuarentena = 3\n"])
def test_config_invalida_da_config_error(tmp_path, texto):
    with pytest.raises(config.ConfigError, match="cuarentena"):
        config.cargar(_toml(tmp_path, texto))


def test_ejemplo_de_despliegue_la_deja_desactivada():
    from pathlib import Path
    ejemplo = Path(__file__).resolve().parent.parent / "despliegue" / "config.toml.example"
    c = config.cargar(str(ejemplo))
    assert c.cuarentena_activa is False and c.cuarentena_tope_por_scan == 5


# --- collector y motor: create_time no cambia los hallazgos --------------------------------------

def test_collector_recoge_ppid_y_create_time():
    fuente = lambda: [{"pid": 3, "ppid": 2, "name": "x", "username": "ana", "exe": "/tmp/m", "cmdline": ["/tmp/m"],
                       "create_time": 1700000000.5}]
    [p] = collector.recolectar(fuente)["procesos"]
    assert p["create_time"] == 1700000000.5 and p["ppid"] == 2
    assert "create_time" in collector._ATRIBUTOS and "ppid" in collector._ATRIBUTOS


def test_create_time_no_influye_en_los_hallazgos():
    a = copy.deepcopy(ESTADO)
    b = copy.deepcopy(ESTADO)
    a["procesos"]["procesos"] = [proc(10, ct=1.0), proc(11, "/home/u/z (deleted)", ct=2.0)]
    b["procesos"]["procesos"] = [proc(10, ct=999.0), proc(11, "/home/u/z (deleted)", ct=555.0)]
    assert motor.comparar(a, ESTADO) == motor.comparar(b, ESTADO) != []


# --- senales reales a un hijo inofensivo ---------------------------------------------------------

def _estado_real(pid):
    with open(f"/proc/{pid}/stat") as f:
        return f.read().rsplit(")", 1)[1].split()[0]


def _esperar(pid, estados, limite=5.0):
    fin = time.monotonic() + limite
    while time.monotonic() < fin:
        if _estado_real(pid) in estados:
            return True
        time.sleep(0.02)
    return False


@pytest.fixture
def hijo():
    p = subprocess.Popen(["sleep", "60"])
    try:
        yield p
    finally:
        p.kill()
        p.wait()


def _datos_reales(p):
    ps = psutil.Process(p.pid)
    return cuarentena.datos_de({"pid": p.pid, "nombre": ps.name(), "exe": ps.exe(), "cmdline": ps.cmdline(),
                                "usuario": ps.username(), "create_time": ps.create_time()}, "PROC-EXE-TMP")


def test_senales_reales_stop_cont_kill_sobre_un_hijo(hijo):
    ops, d = cuarentena.Sistema(), _datos_reales(hijo)
    assert cuarentena.verificar(d, ops)[0] is None
    assert cuarentena.suspender(d, ops).ok and _esperar(hijo.pid, {"T", "t"})
    assert psutil.Process(hijo.pid).status() == psutil.STATUS_STOPPED
    assert cuarentena.suspender(d, ops).ok  # ya parado: sin otra senal
    assert cuarentena.liberar(d, ops).ok and _esperar(hijo.pid, {"S", "R"})
    assert cuarentena.suspender(d, ops).ok and _esperar(hijo.pid, {"T", "t"})
    assert cuarentena.terminar(d, ops).senal == "SIGKILL"
    assert hijo.wait(timeout=5) == -signal.SIGKILL


def test_hijo_real_con_create_time_distinto_no_recibe_senal(hijo):
    d = _datos_reales(hijo)
    d["create_time"] -= 100
    a = cuarentena.suspender(d, cuarentena.Sistema())
    assert not a.ok and "create_time" in a.motivo
    time.sleep(0.1)
    assert _estado_real(hijo.pid) in {"S", "R"}


def test_hijo_real_de_punta_a_punta_con_decidir(hijo, tmp_path):
    sol = Solicitudes(str(tmp_path / "s.db"))
    dep = ejecutor.Dependencias(sol=sol, log=auditlog.LogAuditoria(str(tmp_path / "a.log")), entorno=_entorno())
    ps = psutil.Process(hijo.pid)
    p = {"pid": hijo.pid, "ppid": ps.ppid(), "nombre": ps.name(), "exe": ps.exe(), "cmdline": ps.cmdline(),
         "usuario": ps.username(), "create_time": ps.create_time()}
    ops = cuarentena.Sistema()
    assert cuarentena.contener(dep, ops, p, "PROC-EXE-TMP") == "suspendido"
    assert _esperar(hijo.pid, {"T", "t"})
    assert cuarentena.decidir(dep, ops, 1, ADMIN, "liberar").codigo == 0 and _esperar(hijo.pid, {"S", "R"})
    assert sol.obtener(1)["estado"] == "ejecutada"
    assert cuarentena.contener(dep, ops, p, "PROC-EXE-TMP", previa=None) == "suspendido"  # una solicitud nueva
    assert cuarentena.decidir(dep, ops, 2, ADMIN, "terminar").codigo == 0
    assert hijo.wait(timeout=5) == -signal.SIGKILL
    assert auditlog.verificar(str(tmp_path / "a.log"))[0]


def test_contener_con_log_roto_no_envia_senal(tmp_path):
    sol = Solicitudes(str(tmp_path / "s.db"))
    dep = ejecutor.Dependencias(sol=sol, log=LogRoto(), entorno=_entorno())
    f = Falso()
    p = f.alta(proc(10))
    assert cuarentena.contener(dep, f.sistema(), p, "PROC-EXE-TMP") == "sin-auditar"
    assert f.senales == [] and dep.avisos and sol.obtener(1)["estado"] == "pendiente"
