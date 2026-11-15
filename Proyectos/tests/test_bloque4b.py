"""Bloque 4b: correcciones de seguridad tras la revision del bloque 4. Todo en tmp_path; el unico proceso
real es un 'sh -c' inofensivo para comprobar el grupo de procesos, el cwd y la umask."""
import json
import os
import subprocess
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from bastionlx import cli, rutas
from bastionlx.alertas import auditlog
from bastionlx.bastionado import buzon, catalogo, ejecutor, intentos
from bastionlx.bastionado.catalogo import ErrorCatalogo, entorno_falso, validar
from bastionlx.bastionado.solicitudes import Solicitudes
from bastionlx.collectors import sudoers
from bastionlx.rules import motor
from conftest import entorno_admin
from test_admin_cli import entorno  # noqa: F401  (fixture)
from test_buzon import _env, argv_ok, b, dejar, solicitudes  # noqa: F401  (b es fixture)
from test_ejecutor import ADMIN, Ejecutor, Reloj, _entorno

USERADD, USERMOD, GPASSWD = catalogo.USERADD, catalogo.USERMOD, catalogo.GPASSWD


# --- (1) buzon no bloqueable ---------------------------------------------------------------------

@pytest.fixture
def cuarentena(b):
    os.makedirs(rutas.CUARENTENA, mode=0o700)
    os.chmod(rutas.CUARENTENA, 0o700)
    return rutas.CUARENTENA


def dejar_dir(b, uid, nombre, base=None):
    """Directorio no vacio (no se puede borrar con rmdir) con dueno simulado."""
    ruta = os.path.join(base or b.ruta, nombre)
    os.mkdir(ruta)
    open(os.path.join(ruta, "dentro"), "w").close()
    b.fstat.duenos[os.stat(ruta).st_ino] = uid
    return ruta


def test_200_directorios_no_vacios_no_bloquean_otro_uid_ni_al_mismo(b, cuarentena):
    for i in range(200):
        dejar_dir(b, 1000, f"0-{i:04d}")  # por orden alfabetico irian antes que todo lo demas
    dejar(b, {"argv": argv_ok(1)}, uid=1001, nombre="z-ana")
    dejar(b, {"argv": argv_ok(2)}, uid=1000, nombre="z-juan")
    res = buzon.pasada(b.ctx)
    assert 1001 in [s["solicitante_uid"] for s in solicitudes()]
    buzon.pasada(b.ctx)  # como muy tarde en la siguiente pasada entra tambien la del mismo uid
    assert sorted(s["solicitante_uid"] for s in solicitudes()) == [1000, 1001]
    assert os.listdir(b.ruta) == []
    enviados = os.listdir(cuarentena)
    assert len(enviados) == 200 and all(n.startswith("1000-") for n in enviados)
    assert all(os.path.exists(os.path.join(cuarentena, n, "dentro")) for n in enviados)  # nada borrado
    (h,) = [x for x in res.hallazgos if x["huella"].startswith("BUZON-DESCARTE:1000:")]
    assert "no ingerible: 200" in h["detalle"]


def test_sin_cuarentena_se_omite_sin_fallar_y_no_cuenta(b):
    for i in range(200):
        dejar_dir(b, 1000, f"0-{i:04d}")
    dejar(b, {"argv": argv_ok(1)}, uid=1001, nombre="z-ana")
    dejar(b, {"argv": argv_ok(2)}, uid=1000, nombre="z-juan")
    res = buzon.pasada(b.ctx)
    assert sorted(s["solicitante_uid"] for s in solicitudes()) == [1000, 1001]
    assert len(os.listdir(b.ruta)) == 200  # siguen ahi, pero no ocupan el lote
    assert any("cuarentena" in a for a in res.avisos)
    assert res.descartes["no ingerible"] == 200
    buzon.pasada(b.ctx)  # la siguiente pasada tampoco falla


def test_cupo_por_uid_y_pasada(b):
    for i in range(30):
        dejar(b, b"basura", uid=1000, nombre=f"a-{i:02d}")
    for i in range(3):
        dejar(b, b"basura", uid=1001, nombre=f"b-{i:02d}")
    dejar(b, {"argv": argv_ok(1)}, uid=1001, nombre="z-ana")
    res = buzon.pasada(b.ctx)
    assert res.descartes == {"JSON invalido": 23} and len(res.ingeridas) == 1
    restantes = os.listdir(b.ruta)
    assert len(restantes) == 10 and all(n.startswith("a-") for n in restantes)
    assert any("quedan 10" in a for a in res.avisos)
    assert buzon.MAX_POR_UID == 20 and buzon.MAX_FICHEROS == 200


def test_lote_total_repartido_por_turnos(b):
    for uid in (1000, 1001):
        for i in range(10):
            dejar(b, b"basura", uid=uid, nombre=f"{uid}-{i:02d}")
    res = buzon.pasada(b.ctx, max_ficheros=6)
    assert sum(res.descartes.values()) == 6
    restantes = os.listdir(b.ruta)
    assert sum(n.startswith("1000-") for n in restantes) == 7 and sum(n.startswith("1001-") for n in restantes) == 7


def test_lo_atascado_en_trabajo_va_a_cuarentena(b, cuarentena):
    os.makedirs(rutas.TRABAJO, mode=0o700)
    dejar_dir(b, 1000, "atascado", base=rutas.TRABAJO)
    dejar(b, {"argv": argv_ok(1)}, uid=1000)
    res = buzon.pasada(b.ctx)
    assert os.listdir(rutas.TRABAJO) == [] and len(res.ingeridas) == 1
    (n,) = os.listdir(cuarentena)
    assert n.startswith("1000-")


def test_directorio_vacio_se_borra_normalmente(b, cuarentena):
    ruta = os.path.join(b.ruta, "vacio")
    os.mkdir(ruta)
    res = buzon.pasada(b.ctx)
    assert res.descartes == {"no es fichero regular": 1} and os.listdir(cuarentena) == [] and not os.path.exists(ruta)


def test_cuarentena_insegura_no_se_usa(b, cuarentena):
    os.chmod(cuarentena, 0o755)
    dejar_dir(b, 1000, "d")
    res = buzon.pasada(b.ctx)
    assert os.listdir(cuarentena) == [] and os.listdir(b.ruta) == ["d"]
    assert any("0700" in a for a in res.avisos)


# --- (2) privilegios por GID ---------------------------------------------------------------------

def _u(nombre, uid, gid=None):
    return {"nombre": nombre, "uid": uid, "gid": gid or uid, "home": f"/home/{nombre}", "shell": "/bin/bash"}


def _g(nombre, gid, miembros=()):
    return {"nombre": nombre, "gid": gid, "miembros": list(miembros)}


def _env_gid(grupos_sudoers=()):
    usuarios = [_u("juan", 1000), _u("ana", 1001), _u("pepa", 1002), _u("admin1", 1100)]
    grupos = [_g("bastionlx", 990, ["admin1"]), _g("bastion2", 990, ["pepa"]), _g("shadow", 42), _g("sombra", 42),
              _g("admin", 3000), _g("ops", 3001), _g("devs", 2000)]
    return entorno_falso(usuarios, grupos, grupos_sudoers=grupos_sudoers)


def test_grupo_citado_en_sudoers_es_critico():
    assert validar([USERMOD, "-aG", "admin", "juan"], _env_gid())["severidad"] == "sospechoso"
    assert validar([USERMOD, "-aG", "admin", "juan"], _env_gid(["admin"]))["severidad"] == "critico"
    assert validar([GPASSWD, "-a", "juan", "ops"], _env_gid(["ops"]))["severidad"] == "critico"


def test_grupo_con_el_gid_de_shadow_y_otro_nombre_es_critico():
    for argv in ([USERMOD, "-aG", "sombra", "juan"], [USERMOD, "-g", "sombra", "juan"], [GPASSWD, "-a", "juan", "sombra"],
                 [USERADD, "-G", "devs,sombra", "pepe"]):
        assert validar(argv, _env_gid())["severidad"] == "critico", argv


def test_gid_de_un_grupo_citado_en_sudoers_por_otro_nombre():
    env = entorno_falso([_u("juan", 1000)], [_g("ops", 3001), _g("ops2", 3001)], grupos_sudoers=["ops"])
    assert validar([USERMOD, "-aG", "ops2", "juan"], env)["severidad"] == "critico"
    env = entorno_falso([_u("juan", 1000)], [_g("ops", 3001)], grupos_sudoers=["#3001"])  # %#gid sin resolver
    assert validar([USERMOD, "-aG", "ops", "juan"], env)["severidad"] == "critico"


@pytest.mark.parametrize("argv", [
    [GPASSWD, "-a", "juan", "bastion2"], [USERMOD, "-aG", "bastion2", "juan"], [USERMOD, "-g", "bastion2", "juan"],
    [USERADD, "-G", "bastion2", "pepe"],
])
def test_grupo_con_el_gid_de_admins_se_rechaza(argv):
    with pytest.raises(ErrorCatalogo, match="GID del grupo de admins"):
        validar(argv, _env_gid())


def test_miembro_de_un_alias_del_grupo_admin_esta_protegido():
    env = _env_gid()
    assert env.miembros_admin() == {"admin1", "pepa"}
    for argv in ([USERMOD, "-L", "pepa"], ["/usr/sbin/userdel", "pepa"], [GPASSWD, "-a", "pepa", "devs"]):
        with pytest.raises(ErrorCatalogo, match="admin"):
            validar(argv, env)


@pytest.mark.parametrize("nombre,sudoers_", [("wheel", ()), ("sudo", ()), ("ops2", ("ops2",)), ("docker", ())])
def test_useradd_con_nombre_de_grupo_privilegiado_inexistente_es_critico(nombre, sudoers_):
    env = entorno_falso([_u("juan", 1000)], [_g("devs", 2000)], grupos_sudoers=sudoers_)
    assert env.grupo(nombre) is None
    assert validar([USERADD, nombre], env)["severidad"] == "critico"
    assert validar([USERADD, "pepe"], env)["severidad"] == "sospechoso"


def test_sudoers_ilegible_no_falla_y_se_anota(tmp_path):
    env = catalogo.entorno_real(grupo_admin="grupo-que-no-existe-xyz", ruta_sudoers=str(tmp_path / "no"),
                                ruta_sudoers_d=str(tmp_path / "no.d"))
    assert set(env.grupos_sudoers()) == set()
    r = validar([USERADD, "zzbastionlxprueba"], env)
    assert r["severidad"] == "sospechoso"
    assert env.avisos and all("sudoers no legible" in a for a in env.avisos)
    assert len(env.avisos) == 2  # sudoers y sudoers.d, sin repetir aunque se consulte varias veces


def test_sudoers_que_lanza_no_falla():
    def falla():
        raise PermissionError(13, "Permission denied")
    env = entorno_falso([_u("juan", 1000)], [_g("devs", 2000)])
    env = catalogo.Entorno(env.usuario, env.grupo, env.shells, env.uid_min, env.miembros_admin, env.grupo_admin, falla)
    assert validar([USERMOD, "-aG", "devs", "juan"], env)["severidad"] == "sospechoso" and env.avisos


def test_grupos_citados_en_sudoers_reales(tmp_path):
    principal, d = tmp_path / "sudoers", tmp_path / "sudoers.d"
    principal.write_text("Defaults:%nada env_reset\n%admin ALL=(ALL:ALL) ALL\n# %comentado ALL=(ALL) ALL\n")
    d.mkdir()
    (d / "extra").write_text("User_Alias JEFES = %ops, juan\n%#27, %:dominio ALL = NOPASSWD: /bin/ls %noesgrupo\n")
    assert sudoers.grupos_citados(sudoers.recolectar(str(principal), str(d))["reglas"]) == {"admin", "ops", "#27", "dominio"}
    env = catalogo.entorno_real(ruta_sudoers=str(principal), ruta_sudoers_d=str(d))
    assert {"admin", "ops", "dominio"} <= set(env.grupos_sudoers()) and env.avisos == []


def test_motor_por_gid_y_por_sudoers():
    from test_motor import BASE, _regla, _reglas
    import copy
    actual = copy.deepcopy(BASE)
    actual["usuarios"]["grupos"].append({"nombre": "sudo2", "gid": 27, "miembros": ["ana"]})  # GID de sudo
    assert "GRP-MIEMBROS-PRIV" in _reglas(motor.comparar(actual, BASE), motor.CRITICO)
    base = copy.deepcopy(BASE)
    base["usuarios"]["grupos"].append({"nombre": "ops", "gid": 3001, "miembros": []})
    actual = copy.deepcopy(base)
    actual["usuarios"]["grupos"][-1]["miembros"] = ["ana"]
    assert "GRP-MIEMBROS-PRIV" not in _reglas(motor.comparar(actual, base))
    regla = _regla("%ops ALL=(ALL) ALL", todo=True)
    actual["sudoers"]["reglas"].append(regla)
    base["sudoers"]["reglas"].append(regla)
    assert "GRP-MIEMBROS-PRIV" in _reglas(motor.comparar(actual, base), motor.CRITICO)


def test_ingesta_recalcula_la_severidad_como_root(b):
    argv = [USERMOD, "-aG", "contabilidad", "juan"]
    assert buzon.solicitar(argv, _env())[0] == 0  # sin privilegios: sin sudoers, sospechoso
    usuarios = [{"nombre": "juan", "uid": 1000, "gid": 1000, "home": "/home/juan", "shell": "/bin/bash"}]
    grupos = [{"nombre": "contabilidad", "gid": 2001, "miembros": []}, {"nombre": "bastionlx", "gid": 990, "miembros": []}]
    b.ctx.entorno = entorno_falso(usuarios, grupos, shells=("/bin/bash",), grupos_sudoers=["contabilidad"])
    (nombre,) = os.listdir(b.ruta)
    b.fstat.duenos[os.stat(os.path.join(b.ruta, nombre)).st_ino] = 1000
    buzon.pasada(b.ctx)
    (s,) = solicitudes()
    assert s["severidad"] == "critico"


@pytest.fixture
def d(tmp_path):
    reloj = Reloj()
    sol = Solicitudes(str(tmp_path / "s.db"), reloj=reloj)
    notificados = []
    dep = ejecutor.Dependencias(sol=sol, log=auditlog.LogAuditoria(str(tmp_path / "a.log")), entorno=_entorno(),
                                notificar=notificados.extend, ejecutor=Ejecutor())
    return SimpleNamespace(dep=dep, sol=sol, reloj=reloj, notificados=notificados, log=str(tmp_path / "a.log"))


def _entradas(ruta):
    return [json.loads(l)["hallazgo"] for l in open(ruta)]


def test_aprobar_recalcula_severidad_la_guarda_y_la_audita(d):
    argv = [USERMOD, "-aG", "devs", "--", "juan"]
    i = d.sol.crear("operacion", 1000, "juan", "sospechoso", argv=argv)
    base = _entorno()
    d.dep.entorno = entorno_falso([base.usuario("juan"), base.usuario("admin1")],
                                  [base.grupo("devs"), base.grupo("bastionlx")], grupos_sudoers=["devs"])
    r = ejecutor.aprobar(d.dep, i, ADMIN)
    assert r.codigo == 0
    assert d.sol.obtener(i)["severidad"] == "critico"
    entradas = _entradas(d.log)
    assert [e["regla"] for e in entradas] == ["SOLICITUD-SEVERIDAD", "SOLICITUD-EJECUTANDO", "SOLICITUD-EJECUTADA"]
    assert entradas[0]["severidad"] == "critico" and "sospechoso -> critico" in entradas[0]["detalle"]
    assert "severidad=critico" in entradas[1]["detalle"]


def test_aprobar_no_baja_la_severidad(d):
    i = d.sol.crear("operacion", 1000, "juan", "critico", argv=[USERMOD, "-aG", "devs", "--", "juan"])
    assert ejecutor.aprobar(d.dep, i, ADMIN).codigo == 0
    assert d.sol.obtener(i)["severidad"] == "critico"
    assert "SOLICITUD-SEVERIDAD" not in [e["regla"] for e in _entradas(d.log)]


# --- (3) el argv completo no se recorta ----------------------------------------------------------

COMENTARIO = "c" * 256


def _argv_largo(env):
    return validar([USERADD, "-s", "/bin/sh", "-c", COMENTARIO, "pepe"], env)["argv_normalizado"]


def test_comentario_de_256_no_oculta_shell_ni_nombre_en_pendientes_ver_log_y_alerta(entorno, capsys):
    argv = _argv_largo(_entorno())
    sol = Solicitudes(rutas.DB)
    i = sol.crear("operacion", 1000, "juan", "sospechoso", argv=argv)
    # pendientes (y revisar): columnas separadas y el comentario recortado por el centro
    linea = buzon.linea_listado(sol.obtener(i))
    assert "  alta_usuario  pepe  grupos=-  " in linea
    assert "-s /bin/sh" in linea and linea.endswith("-- pepe") and COMENTARIO not in linea
    assert len(linea) < 200 and "ccc...ccc" in linea
    assert buzon.formatear(buzon.Resultado(pendientes=[sol.obtener(i)])).splitlines()[-1] == linea
    # ver: argv completo
    assert cli.main(["ver", str(i)]) == 0
    out = capsys.readouterr().out
    assert f"argv:        /usr/sbin/useradd -s /bin/sh -c {COMENTARIO} -- pepe" in out
    assert "operacion:   alta_usuario" in out and "objetivo:    pepe" in out
    # log y alerta: argv completo, su hash y operacion/objetivo/grupos/severidad en el detalle
    assert cli.main(["aprobar", str(i)]) == 0
    s = sol.obtener(i)
    for h in (_entradas(rutas.LOG)[0], entorno.lotes[0]):
        assert h["regla"] == "SOLICITUD-EJECUTANDO"
        assert h["argv"] == f"/usr/sbin/useradd -s /bin/sh -c {COMENTARIO} -- pepe" and h["hash_argv"] == s["hash_argv"]
        assert ("operacion=alta_usuario objetivo=pepe grupos=- severidad=sospechoso argv=/usr/sbin/useradd -s /bin/sh"
                f" -c {COMENTARIO} -- pepe") in h["detalle"]
        assert h["detalle"].endswith("-- pepe")


def test_ingesta_registra_el_argv_completo(b):
    argv = [USERADD, "-c", COMENTARIO, "-s", "/bin/sh", "-G", "devs,sudo", "pepe"]
    dejar(b, {"argv": argv})
    buzon.pasada(b.ctx)
    (h,) = _entradas(rutas.LOG)
    assert h["regla"] == "SOLICITUD-RECIBIDA" and COMENTARIO in h["argv"] and h["argv"].endswith("-- pepe")
    assert "operacion=alta_usuario objetivo=pepe grupos=devs,sudo severidad=critico" in h["detalle"]
    assert h["detalle"].endswith("-- pepe") and h["hash_argv"] == solicitudes()[0]["hash_argv"]


def test_resumen_no_lanza_con_argv_raro():
    assert catalogo.resumen(None)["operacion"] == "?"
    assert catalogo.resumen(["/bin/ls"]) == {"operacion": "?", "objetivo": "?", "grupos": []}
    assert catalogo.resumen([GPASSWD, "-a", "juan", "devs"]) == {"operacion": "grupo_miembro", "objetivo": "juan",
                                                                 "grupos": ["devs"]}


# --- (4) ejecutor: sesion propia, cwd y umask ----------------------------------------------------

def test_ejecutor_simulado_recibe_sesion_cwd_y_umask(d):
    i = d.sol.crear("operacion", 1000, "juan", "sospechoso", argv=[USERMOD, "-aG", "devs", "--", "juan"])
    ejecutor.aprobar(d.dep, i, ADMIN)
    [(_, op)] = d.dep.ejecutor.llamadas
    assert op["start_new_session"] is True and op["cwd"] == "/" and op["umask"] == 0o022
    assert op["shell"] is False and op["stdin"] is subprocess.DEVNULL and op["timeout"] == 120


OPCIONES_REALES = dict(shell=False, env=dict(ejecutor.ENTORNO_EJECUCION), close_fds=True, stdin=subprocess.DEVNULL,
                       capture_output=True, cwd="/", umask=0o022, start_new_session=True)


def test_proceso_real_cwd_raiz_y_umask_022():
    antes = os.umask(0o077)  # la umask del llamante no se hereda
    try:
        cp = ejecutor.ejecutar_proceso(["/bin/sh", "-c", "pwd; umask; echo $PATH"], timeout=10, **OPCIONES_REALES)
    finally:
        os.umask(antes)
    assert cp.returncode == 0
    assert cp.stdout.decode().split() == ["/", "0022", "/usr/sbin:/usr/bin:/sbin:/bin"]


def _vivo(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] not in ("Z", "X")
    except (FileNotFoundError, ProcessLookupError):  # murio entre el open y el read: ya no existe
        return False


def test_timeout_mata_todo_el_grupo_de_procesos():
    inicio = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired) as e:
        ejecutor.ejecutar_proceso(["/bin/sh", "-c", "sleep 5 & echo $!; wait"], timeout=1.5, **OPCIONES_REALES)
    assert time.monotonic() - inicio < 4  # no espera al nieto
    nieto = int(e.value.output.split()[0])
    for _ in range(40):  # 2 s: el nieto dormiria 3,5 s mas, asi que si muere es por el killpg
        if not _vivo(nieto):
            break
        time.sleep(0.05)
    assert not _vivo(nieto)


def test_timeout_real_deja_la_solicitud_incierta(d):
    d.dep.ejecutor = lambda argv, **op: ejecutor.ejecutar_proceso(["/bin/sh", "-c", "sleep 5 & wait"], **op)
    d.dep.timeout = 0.5
    i = d.sol.crear("operacion", 1000, "juan", "sospechoso", argv=[USERMOD, "-aG", "devs", "--", "juan"])
    r = ejecutor.aprobar(d.dep, i, ADMIN)
    assert r.codigo == ejecutor.SALIDA_INCIERTA and d.sol.obtener(i)["estado"] == "incierta"


# --- (5a) un fallo del ancla no contradice al log ------------------------------------------------

def _ancla_rota(h):
    raise OSError(111, "Connection refused")


def test_fallo_del_ancla_tras_fsync_no_lanza(tmp_path, capsys):
    ruta = str(tmp_path / "a.log")
    h = auditlog.LogAuditoria(ruta, ancla=_ancla_rota).registrar({"regla": "R"})
    assert json.loads(open(ruta).read())["hash"] == h and auditlog.verificar(ruta)[0]
    assert "ancla" in capsys.readouterr().err


def test_aprobar_rechazar_y_resolver_con_ancla_rota(d, capsys):
    d.dep.log = auditlog.LogAuditoria(d.log, ancla=_ancla_rota)
    argv = [USERMOD, "-aG", "devs", "--", "juan"]
    a, r, x = (d.sol.crear("operacion", 1000, "juan", "sospechoso", argv=argv) for _ in range(3))
    assert ejecutor.aprobar(d.dep, a, ADMIN).codigo == 0 and d.sol.obtener(a)["estado"] == "ejecutada"
    assert ejecutor.rechazar(d.dep, r, ADMIN).codigo == 0 and d.sol.obtener(r)["estado"] == "rechazada"
    d.sol.pasar_a_ejecutando(x, "admin1")
    d.reloj.avanzar(minutes=11)
    d.sol.marcar_inciertas()
    assert ejecutor.resolver(d.dep, x, ADMIN, True).codigo == 0 and d.sol.obtener(x)["estado"] == "ejecutada"
    assert [e["regla"] for e in _entradas(d.log)] == [
        "SOLICITUD-EJECUTANDO", "SOLICITUD-EJECUTADA", "SOLICITUD-RECHAZADA", "SOLICITUD-RESUELTA"]
    assert "ancla" in capsys.readouterr().err


# --- (5b) limite de INTENTO-NO-AUTORIZADO --------------------------------------------------------

class RelojMovil:
    def __init__(self):
        self.t = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self):
        return self.t


@pytest.fixture
def intento(monkeypatch):
    Solicitudes(rutas.DB)  # la base existe (la crea el despliegue)
    reloj, enviados = RelojMovil(), []
    monkeypatch.setattr(cli, "_limite_intentos", lambda: intentos.LimiteIntentos(rutas.DB, reloj=reloj))
    monkeypatch.setattr(cli, "_crear_syslog", lambda cfg: SimpleNamespace(enviar=enviados.append, anclar=lambda h: None))
    return SimpleNamespace(reloj=reloj, enviados=enviados)


def _intentar(monkeypatch, uid=1000):
    monkeypatch.setattr(cli, "_entorno_roles", lambda: entorno_admin(sudo_uid=uid, sudo_user=None))
    assert cli.main(["show"]) == 1


def _intentos_en_log():
    try:
        return [e for e in _entradas(rutas.LOG) if e["regla"] == "INTENTO-NO-AUTORIZADO"]
    except FileNotFoundError:
        return []


def test_un_intento_por_uid_cada_5_minutos_en_el_log(intento, monkeypatch):
    for minuto in (0, 1, 2):
        intento.reloj.t = datetime(2026, 1, 1, 0, minuto, tzinfo=timezone.utc)
        _intentar(monkeypatch)
    assert len(_intentos_en_log()) == 1
    assert len(intento.enviados) == 3  # syslog los recibe todos
    assert "repetido n=1" in intento.enviados[1]["detalle"] and "repetido n=2" in intento.enviados[2]["detalle"]
    _intentar(monkeypatch, uid=1001)  # otro uid: entrada propia
    assert len(_intentos_en_log()) == 2
    intento.reloj.t += timedelta(minutes=6)
    _intentar(monkeypatch)
    ultimas = _intentos_en_log()
    assert len(ultimas) == 3 and "2 intento(s) repetido(s)" in ultimas[-1]["detalle"]


def test_limite_sin_base_de_datos_no_falla_y_registra(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_entorno_roles", lambda: entorno_admin(sudo_uid=1000, sudo_user=None))
    assert not os.path.exists(rutas.DB)
    assert cli.main(["show"]) == 1 and cli.main(["show"]) == 1
    assert len(_intentos_en_log()) == 2 and not os.path.exists(rutas.DB)  # sin base no limita ni la crea
    assert "Traceback" not in capsys.readouterr().err


def test_limite_que_lanza_no_falla(monkeypatch):
    def roto():
        raise RuntimeError("boom")
    monkeypatch.setattr(cli, "_limite_intentos", roto)
    _intentar(monkeypatch)
    assert len(_intentos_en_log()) == 1


def test_limite_intentos_directo(tmp_path):
    ruta = str(tmp_path / "x.db")
    Solicitudes(ruta)
    reloj = RelojMovil()
    lim = intentos.LimiteIntentos(ruta, reloj=reloj)
    assert lim.comprobar(5) == (True, 0)
    assert lim.comprobar(5) == (False, 1)
    reloj.t += timedelta(minutes=4, seconds=59)
    assert lim.comprobar(5) == (False, 2)
    reloj.t += timedelta(minutes=5)
    assert lim.comprobar(5) == (True, 2)
    assert lim.comprobar(6) == (True, 0)


# --- (6) nombres con fullmatch -------------------------------------------------------------------

@pytest.mark.parametrize("nombre", ["juan\n", "juan\x00", "JUAN", "\njuan", "juan\r\n"])
def test_expresion_de_nombres_rechaza_por_si_misma(nombre):
    assert catalogo.RE_NOMBRE.fullmatch(nombre) is None
    assert not catalogo.nombre_valido(nombre)
    with pytest.raises(ErrorCatalogo, match="no valido"):
        catalogo._nombre(nombre, "nombre")  # sin pasar por el filtro de caracteres de control


def test_expresion_de_nombres_acepta_los_validos():
    assert catalogo.nombre_valido("juan") and catalogo.nombre_valido("_a-1") and catalogo.nombre_valido("a" * 32)
    assert not catalogo.nombre_valido("a" * 33) and not catalogo.nombre_valido(None)
