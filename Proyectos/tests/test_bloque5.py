"""Bloque 5: efectos esperados, OP-SIN-APROBAR y reconciliacion parcial de la baseline.
Estados falsos en memoria y ejecucion simulada: nada toca el sistema real."""
import copy
import json
import subprocess
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from bastionlx import cli, rutas
from bastionlx.alertas import auditlog
from bastionlx.baseline import store
from bastionlx.bastionado import catalogo, efectos
from bastionlx.bastionado.solicitudes import VENTANA_EFECTO, Solicitudes
from bastionlx.rules import motor

USERADD, USERMOD, GPASSWD, USERDEL, PASSWD = (
    "/usr/sbin/useradd", "/usr/sbin/usermod", "/usr/bin/gpasswd", "/usr/sbin/userdel", "/usr/bin/passwd")


# --- estados falsos ------------------------------------------------------------------------------

def U(nombre, uid, gid=None):
    return {"nombre": nombre, "uid": uid, "gid": uid if gid is None else gid, "gecos": "",
            "home": "/root" if uid == 0 else f"/home/{nombre}", "shell": "/bin/bash"}


def G(nombre, gid, miembros=()):
    return {"nombre": nombre, "gid": gid, "miembros": sorted(miembros)}


def estado_base() -> dict:
    return {
        "usuarios": {
            "usuarios": [U("root", 0), U("juan", 1000), U("ana", 1001), U("admin1", 1500)],
            "grupos": [G("root", 0), G("adm", 4), G("sudo", 27), G("docker", 998), G("bastionlx", 990, ["admin1"]),
                       G("juan", 1000), G("ana", 1001), G("admin1", 1500), G("devs", 2000)],
            "shadow": {"existe": True, "permisos": "0640", "uid": 0, "gid": 42, "mtime": 0},
            "errores": [],
        },
        "sudoers": {"reglas": [], "errores": []},
        "procesos": {"procesos": [], "errores": []},
    }


def entorno_de(estado: dict, grupo_admin: str = "bastionlx"):
    u = estado["usuarios"]
    usuarios = [{k: x[k] for k in ("nombre", "uid", "gid", "home", "shell")} for x in u["usuarios"]]
    return catalogo.entorno_falso(usuarios, [dict(g) for g in u["grupos"]], grupo_admin=grupo_admin)


def aplicar(estado: dict, argv: list[str]) -> None:
    """Simula sobre el estado falso lo que haria el comando (argv ya normalizado)."""
    us, gs = estado["usuarios"]["usuarios"], estado["usuarios"]["grupos"]
    binario, args = argv[0], argv[1:]
    nombre = args[-1]
    por_grupo = {g["nombre"]: g for g in gs}

    def anadir(usuario, grupo):
        por_grupo[grupo]["miembros"] = sorted(set(por_grupo[grupo]["miembros"]) | {usuario})

    def quitar(usuario, grupo):
        por_grupo[grupo]["miembros"] = [m for m in por_grupo[grupo]["miembros"] if m != usuario]

    if binario == USERADD:
        nuevo = max([x["uid"] for x in us] + [g["gid"] for g in gs if g["gid"] < 60000]) + 1
        us.append(U(nombre, nuevo))
        gs.append(G(nombre, nuevo))
        por_grupo[nombre] = gs[-1]
        if "-G" in args:
            for g in args[args.index("-G") + 1].split(","):
                anadir(nombre, g)
    elif binario == USERMOD:
        accion = args[0]
        if accion == "-aG":
            for g in args[1].split(","):
                anadir(nombre, g)
        elif accion == "-G":
            for g in gs:
                quitar(nombre, g["nombre"])
            for g in args[1].split(","):
                anadir(nombre, g)
        elif accion == "-g":
            next(x for x in us if x["nombre"] == nombre)["gid"] = por_grupo[args[1]]["gid"]
    elif binario == GPASSWD:
        (anadir if args[0] == "-a" else quitar)(args[1], args[2])
    elif binario == USERDEL:
        us[:] = [x for x in us if x["nombre"] != nombre]
        gs[:] = [g for g in gs if g["nombre"] != nombre]
        for g in gs:
            g["miembros"] = [m for m in g["miembros"] if m != nombre]


# --- el efecto calculado coincide con los hallazgos reales del motor ------------------------------

def _juan_en_sudo(e):
    e["usuarios"]["grupos"][2]["miembros"] = ["juan"]


def _ana_en_docker(e):
    next(g for g in e["usuarios"]["grupos"] if g["nombre"] == "docker")["miembros"] = ["ana"]


def _nada(e):
    pass


CASOS = [
    ("alta_con_sudo", [USERADD, "-m", "-G", "sudo", "novo"], _nada),
    ("alta_con_dos_privilegiados", [USERADD, "-G", "sudo,docker,devs", "novo"], _nada),
    ("alta_sin_grupos", [USERADD, "-m", "novo"], _nada),
    ("alta_con_grupo_normal", [USERADD, "-G", "devs", "novo"], _nada),
    ("alta_con_nombre_de_grupo_privilegiado", [USERADD, "libvirt"], _nada),
    ("aG_privilegiado", [USERMOD, "-aG", "sudo", "juan"], _nada),
    ("aG_mixto", [USERMOD, "-aG", "sudo,devs,docker", "juan"], _nada),
    ("aG_normal", [USERMOD, "-aG", "devs", "juan"], _nada),
    ("G_reemplaza", [USERMOD, "-G", "sudo,devs", "juan"], _nada),
    ("g_privilegiado", [USERMOD, "-g", "sudo", "juan"], _nada),
    ("g_normal", [USERMOD, "-g", "devs", "juan"], _nada),
    ("bloqueo_L", [USERMOD, "-L", "juan"], _nada),
    ("desbloqueo_U", [USERMOD, "-U", "juan"], _nada),
    ("gpasswd_a", [GPASSWD, "-a", "juan", "sudo"], _nada),
    ("gpasswd_a_normal", [GPASSWD, "-a", "juan", "devs"], _nada),
    ("gpasswd_d", [GPASSWD, "-d", "juan", "sudo"], _juan_en_sudo),
    ("baja", [USERDEL, "-r", "ana"], _nada),
    ("baja_con_grupo_privilegiado", [USERDEL, "ana"], _ana_en_docker),
    ("passwd_l", [PASSWD, "-l", "juan"], _nada),
    ("passwd_u", [PASSWD, "-u", "juan"], _nada),
]


@pytest.mark.parametrize("argv,previo", [c[1:] for c in CASOS], ids=[c[0] for c in CASOS])
def test_el_efecto_calculado_coincide_con_el_motor(argv, previo):
    antes = estado_base()
    previo(antes)
    entorno = entorno_de(antes)
    v = catalogo.validar(argv, entorno)
    ef = efectos.efecto_esperado(v, entorno)
    despues = copy.deepcopy(antes)
    aplicar(despues, v["argv_normalizado"])

    reales = {(h["regla"], h["huella"]) for h in motor.comparar(despues, antes)}
    previstos = {(h["regla"], h["huella"]) for h in ef["hallazgos"]}
    assert reales == previstos
    assert all(h["huella"] == motor.huella(h["regla"], h["clave"]) for h in ef["hallazgos"])
    # el mismo efecto sale desde el argv normalizado y el estado de despues (resolver --ejecutada)
    assert efectos.efecto_de_argv(v["argv_normalizado"], entorno_de(despues)) == ef
    # y con ese efecto vigente todo queda autorizado: normal, con el id, sin OP-SIN-APROBAR
    comp = motor.comparar_con_efectos(despues, antes, efectos=[{**ef, "id": 7}])
    assert len(comp.hallazgos) == len(reales)
    assert all(h["severidad"] == "normal" and h["autorizado"] == 7 for h in comp.hallazgos)
    assert comp.usados == [7]


def test_claves_afectadas_de_cada_operacion():
    antes = estado_base()
    entorno = entorno_de(antes)

    def ef(*argv):
        return efectos.efecto_esperado(catalogo.validar(list(argv), entorno), entorno)

    alta = ef(USERADD, "-G", "sudo,devs", "novo")
    assert alta["usuarios"] == ["novo"] and alta["grupos"] == ["novo", "sudo"] and not alta["quitar"]
    assert alta["miembros"] == {"sudo": ["novo"]}
    assert sorted(h["regla"] for h in alta["hallazgos"]) == ["GRP-MIEMBROS-PRIV", "GRP-NUEVO", "USR-GRUPO-PRIV", "USR-NUEVO"]
    baja = ef(USERDEL, "-r", "ana")
    assert baja["hallazgos"] == [] and baja["quitar"] and baja["usuarios"] == ["ana"] and baja["grupos"] == ["ana"]
    for vacia in (ef(PASSWD, "-l", "juan"), ef(USERMOD, "-L", "juan"), ef(GPASSWD, "-d", "juan", "sudo")):
        assert vacia["hallazgos"] == [] and vacia["usuarios"] == [] and vacia["grupos"] == [] and not vacia["quitar"]
    assert ef(USERMOD, "-g", "sudo", "juan")["usuarios"] == ["juan"]


# --- almacenamiento: guardar, vigentes, consumir, ventana -----------------------------------------

class Reloj:
    def __init__(self):
        self.t = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self):
        return self.t


def _sol_ejecutada(sol, estado="ejecutada"):
    i = sol.crear("operacion", 1000, "juan", "sospechoso", argv=[USERMOD, "-aG", "devs", "--", "juan"])
    sol.transicionar(i, "pendiente", "ejecutando")
    sol.transicionar(i, "ejecutando", estado)
    return i


def test_guardar_vigentes_consumir_un_solo_uso(tmp_path):
    reloj = Reloj()
    sol = Solicitudes(str(tmp_path / "s.db"), reloj=reloj)
    i = _sol_ejecutada(sol)
    assert sol.efectos_vigentes() == []
    assert sol.guardar_efecto(i, {"hallazgos": []})
    [e] = sol.efectos_vigentes()
    assert e["id"] == i and e["consumido"] is None
    assert sol.consumir_efecto(i) is True
    assert sol.efectos_vigentes() == []
    assert sol.consumir_efecto(i) is False  # un solo uso
    assert sol.consumir_efecto(999) is False


def test_efecto_solo_se_guarda_si_la_solicitud_esta_ejecutada(tmp_path):
    sol = Solicitudes(str(tmp_path / "s.db"), reloj=Reloj())
    for estado in ("fallida", "incierta"):
        assert sol.guardar_efecto(_sol_ejecutada(sol, estado), {"hallazgos": []}) is False
    pendiente = sol.crear("operacion", 1000, "juan", "sospechoso", argv=[USERMOD, "-L", "--", "juan"])
    assert sol.guardar_efecto(pendiente, {"hallazgos": []}) is False
    assert sol.efectos_vigentes() == []


def test_ventana_de_7_dias_con_reloj_inyectado(tmp_path):
    reloj = Reloj()
    sol = Solicitudes(str(tmp_path / "s.db"), reloj=reloj)
    assert VENTANA_EFECTO == timedelta(days=7)
    i = _sol_ejecutada(sol)
    sol.guardar_efecto(i, {"hallazgos": []})
    reloj.t += timedelta(days=6, hours=23)
    assert [e["id"] for e in sol.efectos_vigentes()] == [i]
    reloj.t += timedelta(hours=2)
    assert sol.efectos_vigentes() == []
    corta = Solicitudes(str(tmp_path / "s.db"), reloj=reloj, ventana_efecto=timedelta(days=30))
    assert [e["id"] for e in corta.efectos_vigentes()] == [i]  # configurable


# --- el mundo falso: CLI completo con ejecucion simulada --------------------------------------------

class Mundo:
    def __init__(self, tmp_path, monkeypatch):
        self.estado = estado_base()
        self.mp = monkeypatch
        self.lotes = []
        self.ejecuciones = []
        self.resultado = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        self.excepcion = None
        monkeypatch.setattr(cli, "_recolectar", lambda: copy.deepcopy(self.estado))
        monkeypatch.setattr(cli.catalogo, "entorno_real", lambda grupo: entorno_de(self.estado, grupo))
        monkeypatch.setattr(cli, "_ejecutar", self._ejecutar)
        monkeypatch.setattr(cli.buzon, "escribir_estado", lambda uid, regs, chown=None: None)
        monkeypatch.setattr(cli, "_crear_notificadores",
                            lambda cfg, syslog: [("fake", SimpleNamespace(enviar_lote=self.lotes.extend))])

    def _ejecutar(self, argv, **opciones):
        self.ejecuciones.append(argv)
        if self.excepcion:
            raise self.excepcion
        if self.resultado.returncode == 0:
            aplicar(self.estado, argv)  # el comando "cambia" el sistema falso
        return self.resultado

    def solicitar(self, *argv, uid=1000, nombre="juan"):
        v = catalogo.validar(list(argv), entorno_de(self.estado))
        return Solicitudes(rutas.DB).crear("operacion", uid, nombre, v["severidad"], argv=v["argv_normalizado"])

    def aprobar(self, i):
        return cli.main(["aprobar", str(i)])

    def a_mano(self, *argv):
        aplicar(self.estado, catalogo.validar(list(argv), entorno_de(self.estado))["argv_normalizado"])

    def baseline(self):
        assert cli.main(["init-baseline"]) == 0

    def scan(self, capsys):
        capsys.readouterr()
        codigo = cli.main(["scan"])
        return codigo, capsys.readouterr().out.splitlines()

    def ultima_baseline(self):
        return store.ultima_baseline(store.abrir(rutas.DB))

    def efectos(self):
        return Solicitudes(rutas.DB).efectos_vigentes()

    def entradas_log(self):
        try:
            return [json.loads(l)["hallazgo"] for l in open(rutas.LOG)]
        except FileNotFoundError:
            return []


@pytest.fixture
def mundo(tmp_path, monkeypatch):
    return Mundo(tmp_path, monkeypatch)


def _reglas(lineas):
    return [l.split("]")[0][1:] + " " + l.split("]")[1].split(":")[0].strip() for l in lineas if l.startswith("[")]


# --- guardado del efecto en aprobar y resolver ----------------------------------------------------

def test_aprobar_guarda_el_efecto_solo_si_termina_ejecutada(mundo):
    mundo.baseline()
    ok = mundo.solicitar(USERMOD, "-aG", "sudo", "juan")
    assert mundo.aprobar(ok) == 0
    [e] = mundo.efectos()
    assert e["id"] == ok and {h["regla"] for h in e["hallazgos"]} == {"USR-GRUPO-PRIV", "GRP-MIEMBROS-PRIV"}

    mundo.resultado = SimpleNamespace(returncode=1, stdout=b"", stderr=b"fallo")
    fallida = mundo.solicitar(USERMOD, "-aG", "docker", "ana")
    assert mundo.aprobar(fallida) == cli.SALIDA_FALLIDA

    mundo.resultado = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
    mundo.excepcion = subprocess.TimeoutExpired("x", 1)
    incierta = mundo.solicitar(USERMOD, "-aG", "docker", "juan")
    assert mundo.aprobar(incierta) == cli.SALIDA_INCIERTA

    rechazada = mundo.solicitar(USERMOD, "-aG", "devs", "ana")
    assert cli.main(["rechazar", str(rechazada)]) == 0
    assert [e["id"] for e in mundo.efectos()] == [ok]  # ni fallida, ni incierta, ni rechazada


def test_resolver_ejecutada_guarda_el_efecto_y_no_ejecutada_no(mundo):
    mundo.baseline()
    mundo.excepcion = subprocess.TimeoutExpired("x", 1)
    a = mundo.solicitar(USERADD, "-G", "sudo", "novo")
    b = mundo.solicitar(USERMOD, "-aG", "docker", "ana")
    assert mundo.aprobar(a) == mundo.aprobar(b) == cli.SALIDA_INCIERTA
    assert mundo.efectos() == []
    mundo.a_mano(USERADD, "-G", "sudo", "novo")  # el admin comprueba que si se aplico la primera
    assert cli.main(["resolver", str(a), "--ejecutada"]) == 0
    assert cli.main(["resolver", str(b), "--no-ejecutada"]) == 0
    [e] = mundo.efectos()
    assert e["id"] == a and e["usuarios"] == ["novo"]


def test_init_baseline_consume_los_efectos_vigentes(mundo):
    mundo.baseline()
    for argv in ((USERMOD, "-aG", "sudo", "juan"), (USERADD, "novo")):
        assert mundo.aprobar(mundo.solicitar(*argv)) == 0
    assert len(mundo.efectos()) == 2
    mundo.baseline()
    assert mundo.efectos() == []


# --- scan: autorizado, sin aprobar, extra ----------------------------------------------------------

def test_alta_aprobada_con_sudo_queda_autorizada_y_reconcilia_solo_esas_claves(mundo, capsys):
    mundo.baseline()
    antes = mundo.ultima_baseline()
    i = mundo.solicitar(USERADD, "-m", "-G", "sudo", "novo")
    assert mundo.aprobar(i) == 0
    codigo, lineas = mundo.scan(capsys)
    assert codigo == 0
    hallazgos = [l for l in lineas if l.startswith("[")]
    assert len(hallazgos) == 4 and all(l.startswith("[normal]") and f"autorizado: #{i}" in l for l in hallazgos)
    assert not any("OP-SIN-APROBAR" in l for l in lineas)
    assert {l.split("]")[1].split(":")[0].strip() for l in hallazgos} == {
        "USR-NUEVO", "GRP-NUEVO", "USR-GRUPO-PRIV", "GRP-MIEMBROS-PRIV"}

    despues = mundo.ultima_baseline()
    esperado = copy.deepcopy(antes)
    esperado["usuarios"]["usuarios"].append(U("novo", 2001))  # el simulador toma el siguiente id libre
    esperado["usuarios"]["grupos"].append(G("novo", 2001))
    next(g for g in esperado["usuarios"]["grupos"] if g["nombre"] == "sudo")["miembros"] = ["novo"]
    norm = lambda b: {k: sorted(v, key=lambda e: e["nombre"]) for k, v in b["usuarios"].items() if isinstance(v, list)}
    assert norm(despues) == norm(esperado)
    assert despues["usuarios"]["shadow"] == antes["usuarios"]["shadow"]
    assert despues["sudoers"] == antes["sudoers"] and despues["procesos"] == antes["procesos"]
    assert mundo.efectos() == []  # consumido
    codigo, lineas = mundo.scan(capsys)
    assert codigo == 0 and "Sin desviaciones." in lineas  # y la baseline ya lo contiene


def test_lo_autorizado_se_audita_y_no_se_notifica(mundo, capsys):
    mundo.baseline()
    i = mundo.solicitar(USERADD, "-G", "sudo", "novo")
    mundo.aprobar(i)
    mundo.lotes.clear()
    mundo.scan(capsys)
    assert mundo.lotes == []  # normal: ni un lote
    entradas = mundo.entradas_log()
    auth = [h for h in entradas if h["regla"] == "AUTORIZADO"]
    assert len(auth) == 4 and all(h["severidad"] == "normal" and f"#{i}" in h["detalle"] for h in auth)
    [rec] = [h for h in entradas if h["regla"] == "BASELINE-RECONCILIADA"]
    assert rec["severidad"] == "normal" and "usuario novo" in rec["detalle"] and "grupo sudo" in rec["detalle"]
    assert auditlog.verificar(rutas.LOG)[0]


def test_el_mismo_cambio_a_mano_da_los_hallazgos_originales_mas_op_sin_aprobar(mundo, capsys):
    mundo.baseline()
    mundo.a_mano(USERADD, "-G", "sudo", "novo")
    codigo, lineas = mundo.scan(capsys)
    assert codigo == 3
    reglas = _reglas(lineas)
    for esperado in ("sospechoso USR-NUEVO", "sospechoso GRP-NUEVO", "critico USR-GRUPO-PRIV",
                     "critico GRP-MIEMBROS-PRIV"):
        assert esperado in reglas
    ops = [l for l in lineas if l.startswith("[critico] OP-SIN-APROBAR")]
    assert len(ops) == 3  # usuario novo, grupo novo y grupo sudo: uno por objeto
    assert any("usuario 'novo'" in l for l in ops) and any("grupo 'novo'" in l for l in ops)
    assert any("grupo 'sudo'" in l for l in ops)
    assert not any("autorizado" in l for l in lineas)
    assert mundo.ultima_baseline()["usuarios"]["usuarios"] == estado_base()["usuarios"]["usuarios"]  # no se toca
    assert [h["regla"] for h in mundo.entradas_log()].count("OP-SIN-APROBAR") == 3  # critico: se audita y notifica
    assert [h["regla"] for h in mundo.lotes].count("OP-SIN-APROBAR") == 3


def test_un_cambio_extra_a_mano_da_op_sin_aprobar_solo_por_lo_extra(mundo, capsys):
    mundo.baseline()
    i = mundo.solicitar(USERADD, "-G", "sudo", "novo")
    mundo.aprobar(i)
    mundo.a_mano(USERMOD, "-aG", "docker", "novo")  # ademas de lo aprobado
    codigo, lineas = mundo.scan(capsys)
    assert codigo == 3
    ops = [l for l in lineas if l.startswith("[critico] OP-SIN-APROBAR")]
    assert len(ops) == 2
    assert any("usuario 'novo'" in l and "docker" in l for l in ops) and any("grupo 'docker'" in l for l in ops)
    assert not any("grupo 'sudo'" in l or "grupo 'novo'" in l for l in ops)
    autorizados = [l for l in lineas if f"autorizado: #{i}" in l]
    assert {l.split("]")[1].split(":")[0].strip() for l in autorizados} == {
        "USR-NUEVO", "GRP-NUEVO", "USR-GRUPO-PRIV", "GRP-MIEMBROS-PRIV"}
    # lo extra no entra en la baseline: seguira saltando hasta que el admin lo resuelva
    docker = next(g for g in mundo.ultima_baseline()["usuarios"]["grupos"] if g["nombre"] == "docker")
    assert docker["miembros"] == []


def test_un_miembro_extra_en_el_mismo_grupo_privilegiado_no_se_autoriza(mundo, capsys):
    mundo.baseline()
    mundo.aprobar(mundo.solicitar(USERMOD, "-aG", "sudo", "juan"))
    mundo.a_mano(USERMOD, "-aG", "sudo", "ana")  # misma regla y mismo grupo, otro usuario
    codigo, lineas = mundo.scan(capsys)
    assert codigo == 3
    ops = [l for l in lineas if l.startswith("[critico] OP-SIN-APROBAR")]
    assert any("usuario 'ana'" in l for l in ops) and any("grupo 'sudo'" in l for l in ops)
    assert not any("usuario 'juan'" in l for l in ops)
    sudo = next(g for g in mundo.ultima_baseline()["usuarios"]["grupos"] if g["nombre"] == "sudo")
    assert sudo["miembros"] == ["juan"]  # solo el autorizado entra en la baseline


def test_un_efecto_es_de_un_solo_uso(mundo, capsys):
    mundo.baseline()
    original = mundo.ultima_baseline()
    mundo.aprobar(mundo.solicitar(USERADD, "-G", "sudo", "novo"))
    assert mundo.scan(capsys)[0] == 0  # consume el efecto
    assert mundo.efectos() == []
    # misma situacion, pero respecto a la baseline de antes (sin el usuario): ya nada la autoriza
    comp = motor.comparar_con_efectos(mundo.estado, original, efectos=mundo.efectos())
    assert comp.usados == [] and sum(h["regla"] == "OP-SIN-APROBAR" for h in comp.hallazgos) == 3
    assert all(h["severidad"] != "normal" for h in comp.hallazgos)


def test_limite_conocido_salir_y_volver_a_entrar_tras_reconciliar_no_se_detecta(mundo, capsys):
    mundo.baseline()
    mundo.aprobar(mundo.solicitar(USERADD, "-G", "sudo", "novo"))
    assert mundo.scan(capsys)[0] == 0
    mundo.a_mano(USERDEL, "novo")
    mundo.a_mano(USERADD, "-G", "sudo", "novo")
    codigo, lineas = mundo.scan(capsys)
    assert codigo == 0 and "Sin desviaciones." in lineas  # la baseline ya lo contiene (documentado)


def test_efecto_fuera_de_ventana_no_autoriza(mundo, monkeypatch, capsys):
    mundo.baseline()
    mundo.aprobar(mundo.solicitar(USERADD, "-G", "sudo", "novo"))
    ahora = datetime.now(timezone.utc)
    monkeypatch.setattr(cli, "_solicitudes", lambda: Solicitudes(rutas.DB, reloj=lambda: ahora + timedelta(days=8)))
    codigo, lineas = mundo.scan(capsys)
    assert codigo == 3 and any(l.startswith("[critico] OP-SIN-APROBAR") for l in lineas)
    assert not any("autorizado" in l for l in lineas)
    assert mundo.ultima_baseline()["usuarios"]["usuarios"] == estado_base()["usuarios"]["usuarios"]
    # dentro de la ventana (6 dias) si autoriza
    monkeypatch.setattr(cli, "_solicitudes", lambda: Solicitudes(rutas.DB, reloj=lambda: ahora + timedelta(days=6)))
    assert mundo.scan(capsys)[0] == 0


def test_baja_aprobada_quita_usuario_y_grupo_de_la_baseline_sin_hallazgos(mundo, capsys):
    _ana_en_docker(mundo.estado)
    mundo.baseline()
    assert mundo.aprobar(mundo.solicitar(USERDEL, "-r", "ana")) == 0
    codigo, lineas = mundo.scan(capsys)
    assert codigo == 0 and "Sin desviaciones." in lineas
    assert not any(l.startswith("[") for l in lineas)  # ni un solo hallazgo
    b = mundo.ultima_baseline()["usuarios"]
    assert "ana" not in {u["nombre"] for u in b["usuarios"]} and "ana" not in {g["nombre"] for g in b["grupos"]}
    assert {u["nombre"] for u in b["usuarios"]} == {"root", "juan", "admin1"}
    assert next(g for g in b["grupos"] if g["nombre"] == "docker")["miembros"] == []
    assert mundo.efectos() == []
    assert any("Baseline reconciliada" in l for l in lineas)


def test_baja_a_mano_no_toca_la_baseline_y_no_da_hallazgos(mundo, capsys):
    mundo.baseline()
    mundo.a_mano(USERDEL, "ana")
    assert mundo.scan(capsys)[0] == 0
    assert "ana" in {u["nombre"] for u in mundo.ultima_baseline()["usuarios"]["usuarios"]}


def test_scan_sin_efectos_ni_cambios_no_toca_la_baseline(mundo, capsys):
    mundo.baseline()
    primera = store.abrir(rutas.DB).execute("SELECT COUNT(*) FROM snapshots WHERE tipo = 'baseline'").fetchone()[0]
    assert mundo.scan(capsys)[0] == 0
    assert store.abrir(rutas.DB).execute("SELECT COUNT(*) FROM snapshots WHERE tipo = 'baseline'").fetchone()[0] == primera


def test_usuarios_ilegibles_no_reconcilian_ni_consumen(mundo, capsys):
    mundo.baseline()
    mundo.aprobar(mundo.solicitar(USERADD, "novo"))
    mundo.estado["usuarios"]["errores"] = ["/etc/passwd: Permission denied"]
    codigo, _ = mundo.scan(capsys)
    assert len(mundo.efectos()) == 1
    assert "novo" not in {u["nombre"] for u in mundo.ultima_baseline()["usuarios"]["usuarios"]}


# --- lo que no pasa por el catalogo no genera OP-SIN-APROBAR ---------------------------------------

def test_sudoers_y_procesos_no_generan_op_sin_aprobar(mundo, capsys):
    mundo.baseline()
    mundo.estado["sudoers"]["reglas"] = [{"fichero": "/etc/sudoers.d/x", "regla": "juan ALL=(ALL) NOPASSWD: ALL",
                                          "directiva": False, "nopasswd": True, "all": True}]
    mundo.estado["procesos"]["procesos"] = [{"pid": 9, "nombre": "x", "usuario": "ana", "exe": "/tmp/x",
                                             "cmdline": ["/tmp/x"], "exe_en_tmp": True, "exe_borrado": False}]
    mundo.estado["usuarios"]["shadow"]["permisos"] = "0644"
    codigo, lineas = mundo.scan(capsys)
    assert codigo == 3
    reglas = [l.split("]")[1].split(":")[0].strip() for l in lineas if l.startswith("[")]
    assert {"SUDO-NOPASSWD-ALL", "PROC-EXE-TMP", "SHADOW-PERMISOS"} <= set(reglas)
    assert "OP-SIN-APROBAR" not in reglas


def test_comparar_sigue_siendo_pura_y_sin_op_sin_aprobar():
    antes = estado_base()
    despues = copy.deepcopy(antes)
    aplicar(despues, [USERADD, "novo"])
    copia = copy.deepcopy(despues)
    hallazgos = motor.comparar(despues, antes)
    assert despues == copia and all("clave" not in h and "autorizado" not in h for h in hallazgos)
    assert {h["regla"] for h in hallazgos} == {"USR-NUEVO", "GRP-NUEVO"}
    efectos_vigentes = [{"id": 3, "hallazgos": [], "usuarios": [], "grupos": []}]
    con = motor.comparar_con_efectos(despues, antes, efectos=efectos_vigentes)
    assert efectos_vigentes == [{"id": 3, "hallazgos": [], "usuarios": [], "grupos": []}]
    assert con.usados == [3]  # sin hallazgos previstos: se consume sin autorizar nada
    assert sum(h["regla"] == "OP-SIN-APROBAR" for h in con.hallazgos) == 2


def test_op_sin_aprobar_tiene_huella_estable_y_un_hallazgo_por_objeto():
    antes = estado_base()
    despues = copy.deepcopy(antes)
    aplicar(despues, [USERADD, "-G", "sudo,docker", "novo"])
    a = motor.comparar_con_efectos(despues, antes).hallazgos
    b = motor.comparar_con_efectos(despues, antes).hallazgos
    ops = [h for h in a if h["regla"] == "OP-SIN-APROBAR"]
    assert len(ops) == 4  # usuario novo, grupo novo, grupo sudo y grupo docker
    assert [h["huella"] for h in ops] == [h["huella"] for h in b if h["regla"] == "OP-SIN-APROBAR"]
    assert len({h["huella"] for h in ops}) == 4 and all(h["severidad"] == "critico" for h in ops)
