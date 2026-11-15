"""Buzon (bloque 3): solicitar, estado e ingesta segura. Todo en tmp_path; el dueno de los ficheros se simula
con un fstat inyectado (sin root no se puede hacer chown) y chown se registra en vez de ejecutarse."""
import json
import os
import sqlite3
import stat
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone

import pytest

from bastionlx import cli, rutas
from bastionlx.alertas import auditlog
from bastionlx.bastionado import buzon
from bastionlx.bastionado.catalogo import entorno_falso
from bastionlx.bastionado.solicitudes import Solicitudes

USERADD, USERMOD = "/usr/sbin/useradd", "/usr/sbin/usermod"
SHELLS = ("/bin/bash", "/bin/sh", "/usr/sbin/nologin")
CUENTAS = {
    1000: SimpleNamespace(pw_name="juan", pw_shell="/bin/bash"),
    1001: SimpleNamespace(pw_name="ana", pw_shell="/bin/bash"),
    1002: SimpleNamespace(pw_name="nol", pw_shell="/usr/sbin/nologin"),
    1003: SimpleNamespace(pw_name="falsa", pw_shell="/usr/sbin/false"),
    500: SimpleNamespace(pw_name="svc", pw_shell="/bin/bash"),
    65534: SimpleNamespace(pw_name="nobody", pw_shell="/bin/bash"),
}


def _u(nombre, uid, shell="/bin/bash"):
    return {"nombre": nombre, "uid": uid, "gid": uid, "home": f"/home/{nombre}", "shell": shell}


def _env(uid_min=1000):
    usuarios = [_u("root", 0), _u("juan", 1000), _u("ana", 1001)]
    grupos = [{"nombre": n, "gid": 2000 + i, "miembros": []} for i, n in enumerate(["devs", "contabilidad", "sudo"])]
    grupos.append({"nombre": "bastionlx", "gid": 990, "miembros": []})
    return entorno_falso(usuarios, grupos, shells=SHELLS, uid_min=uid_min)


def argv_ok(i=0):
    return [USERADD, "-c", f"nombre{i}", f"nuevo{i}"]


class FstatFalso:
    """fstat real con dueno y ctime simulados por inodo."""

    def __init__(self):
        self.duenos, self.ctimes = {}, {}

    def __call__(self, fd):
        st = os.fstat(fd)
        return SimpleNamespace(
            st_mode=st.st_mode, st_ino=st.st_ino, st_dev=st.st_dev, st_nlink=st.st_nlink, st_size=st.st_size,
            st_uid=self.duenos.get(st.st_ino, st.st_uid), st_ctime=self.ctimes.get(st.st_ino, st.st_ctime),
        )

    def lstat(self, nombre, dir_fd):
        """lstat por nombre (reparto del lote por uid) con el mismo dueno simulado."""
        st = os.stat(nombre, dir_fd=dir_fd, follow_symlinks=False)
        return SimpleNamespace(st_ino=st.st_ino, st_uid=self.duenos.get(st.st_ino, st.st_uid))


@pytest.fixture
def b(tmp_path, monkeypatch):
    """Buzon 1733 propio del usuario de la prueba (hace de root) y contexto con fstat/chown simulados."""
    monkeypatch.setattr(buzon, "UID_DUENO", os.getuid())
    os.makedirs(rutas.BUZON)
    os.chmod(rutas.BUZON, 0o1733)
    fstat, chowns = FstatFalso(), []
    ctx = buzon.Contexto(
        entorno=_env(), getpwuid=lambda uid: CUENTAS[uid], fstat=fstat, lstat=fstat.lstat,
        chown=lambda ruta, uid, gid: chowns.append((ruta, uid, gid)),
        log=auditlog.LogAuditoria(rutas.LOG),
    )
    return SimpleNamespace(ctx=ctx, fstat=fstat, chowns=chowns, ruta=rutas.BUZON)


def dejar(b, contenido, uid=1000, nombre=None, ctime=None):
    """Deja un fichero 0600 en el buzon y le asigna `uid` como dueno simulado."""
    nombre = nombre or f"f{len(os.listdir(b.ruta))}-{os.urandom(3).hex()}"
    if not isinstance(contenido, bytes):
        contenido = json.dumps(contenido).encode()
    ruta = os.path.join(b.ruta, nombre)
    fd = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, contenido)
    os.close(fd)
    ino = os.stat(ruta).st_ino
    b.fstat.duenos[ino] = uid
    if ctime is not None:
        b.fstat.ctimes[ino] = ctime.timestamp()
    return nombre


def solicitudes():
    return Solicitudes(rutas.DB).listar()


# --- solicitar -----------------------------------------------------------------------------------

def test_solicitar_deja_json_0600_sin_solicitante(b):
    codigo, msg = buzon.solicitar([USERMOD, "-aG", "devs", "juan"], _env())
    assert codigo == 0, msg
    (nombre,) = os.listdir(b.ruta)
    ruta = os.path.join(b.ruta, nombre)
    assert stat.S_IMODE(os.stat(ruta).st_mode) == 0o600
    doc = json.load(open(ruta))
    assert doc == {"argv": [USERMOD, "-aG", "devs", "juan"]}  # el solicitante es el dueno del inodo, no el JSON
    assert os.stat(ruta).st_uid == os.getuid()


def test_solicitar_nombres_aleatorios_distintos(b):
    for _ in range(3):
        assert buzon.solicitar(argv_ok(), _env())[0] == 0
    assert len(set(os.listdir(b.ruta))) == 3


def test_solicitar_fuera_del_catalogo_no_deja_nada(b):
    codigo, msg = buzon.solicitar(["/bin/ls", "/"], _env())
    assert codigo == 1 and "catalogo" in msg
    assert os.listdir(b.ruta) == []


def test_solicitar_mas_de_4kib_rechazado(b, monkeypatch):
    monkeypatch.setattr(buzon, "MAX_BYTES", 30)
    codigo, msg = buzon.solicitar(argv_ok(), _env())
    assert codigo == 1 and "maximo" in msg and os.listdir(b.ruta) == []


def test_solicitar_no_sigue_enlaces_del_buzon(b, tmp_path):
    os.rename(b.ruta, b.ruta + ".real")
    os.symlink(b.ruta + ".real", b.ruta)  # el buzon es un enlace: no se usa
    codigo, msg = buzon.solicitar(argv_ok(), _env())
    assert codigo == 1 and "Traceback" not in msg and os.listdir(b.ruta + ".real") == []


@pytest.mark.parametrize("modo", [0o755, 0o1777, 0o733, 0o1700])
def test_directorio_con_modo_incorrecto_se_rechaza(b, modo):
    os.chmod(b.ruta, modo)
    codigo, msg = buzon.solicitar(argv_ok(), _env())
    assert codigo == 1 and "1733" in msg
    with pytest.raises(buzon.ErrorBuzon, match="1733"):
        buzon.pasada(b.ctx)


def test_directorio_que_no_es_de_root_se_rechaza(b, monkeypatch):
    monkeypatch.setattr(buzon, "UID_DUENO", os.getuid() + 1)
    codigo, msg = buzon.solicitar(argv_ok(), _env())
    assert codigo == 1 and "root" in msg


def test_padre_escribible_por_otros_se_rechaza(b):
    os.chmod(os.path.dirname(b.ruta), 0o777)
    codigo, msg = buzon.solicitar(argv_ok(), _env())
    assert codigo == 1 and "escribible por otros" in msg


def test_buzon_inexistente_error_claro(b):
    os.rmdir(b.ruta)
    codigo, msg = buzon.solicitar(argv_ok(), _env())
    assert codigo == 1 and "buzon" in msg


sin_root = pytest.mark.skipif(os.geteuid() == 0, reason="root ignora los permisos de lectura")


@sin_root
@pytest.mark.parametrize("modo", [0o1333, 0o1313])
def test_solicitar_con_buzon_sin_lectura_funciona_con_o_path_el_codigo_anterior_fallaba(b, monkeypatch, modo):
    """Fallo real de la VM: un usuario normal no tiene lectura sobre el buzon 1733 y O_RDONLY daba
    'Permission denied'. Aqui el directorio no es legible ni para su dueno: con O_RDONLY (codigo anterior)
    open() falla; con O_PATH solicitar crea el fichero."""
    os.chmod(b.ruta, modo)
    monkeypatch.setattr(buzon, "MODO_BUZON", modo)
    with pytest.raises(PermissionError):
        os.open(b.ruta, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)  # lo que hacia el codigo anterior
    with pytest.raises(PermissionError):
        os.listdir(b.ruta)
    codigo, msg = buzon.solicitar(argv_ok(), _env())
    assert codigo == 0, msg
    os.chmod(b.ruta, 0o1733)  # para poder comprobar el resultado
    (nombre,) = os.listdir(b.ruta)
    ruta = os.path.join(b.ruta, nombre)
    assert stat.S_IMODE(os.stat(ruta).st_mode) == 0o600
    assert json.load(open(ruta)) == {"argv": argv_ok()}


def test_solicitar_con_1733_real_no_pide_lectura_del_directorio(b, monkeypatch):
    """Con el modo real 1733, `solicitar` no debe abrir el buzon con O_RDONLY: se simula que el kernel
    niega la lectura (como para un usuario 'otros' de 1733)."""
    real = os.open

    def abrir(ruta, flags, *a, **k):
        if ruta == b.ruta and not flags & os.O_PATH:
            raise PermissionError(13, "Permission denied")
        return real(ruta, flags, *a, **k)

    monkeypatch.setattr(buzon.os, "open", abrir)
    codigo, msg = buzon.solicitar(argv_ok(), _env())
    assert codigo == 0, msg
    assert len(os.listdir(b.ruta)) == 1


def test_solicitar_buzon_no_abrible_error_claro(b, monkeypatch):
    def abrir(ruta, flags, *a, **k):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(buzon.os, "open", abrir)
    codigo, msg = buzon.solicitar(argv_ok(), _env())
    assert codigo == 1 and "no es utilizable" in msg and "Traceback" not in msg


def test_pasada_sigue_abriendo_el_buzon_con_lectura(b, monkeypatch):
    banderas = []
    real = os.open
    monkeypatch.setattr(buzon.os, "open", lambda r, f, *a, **k: banderas.append((r, f)) or real(r, f, *a, **k))
    buzon.pasada(b.ctx)
    (f,) = [f for r, f in banderas if r == b.ruta]
    assert not f & os.O_PATH


def test_solicitar_enlace_simbolico_en_lugar_del_buzon_mensaje_claro(b):
    os.rename(b.ruta, b.ruta + ".real")
    os.symlink(b.ruta + ".real", b.ruta)
    codigo, msg = buzon.solicitar(argv_ok(), _env())
    assert codigo == 1 and "enlace simbolico" in msg
    assert os.listdir(b.ruta + ".real") == []


@pytest.mark.parametrize("modo", [0o755, 0o1777, 0o1733 ^ 0o001])
def test_solicitar_modo_incorrecto_mensaje_claro(b, modo):
    os.chmod(b.ruta, modo)
    codigo, msg = buzon.solicitar(argv_ok(), _env())
    assert codigo == 1 and "debe tener modo 1733" in msg and f"{modo & 0o7777:04o}" in msg


def test_solicitar_dueno_incorrecto_mensaje_claro(b, monkeypatch):
    monkeypatch.setattr(buzon, "UID_DUENO", os.getuid() + 1)
    codigo, msg = buzon.solicitar(argv_ok(), _env())
    assert codigo == 1 and "debe pertenecer a root" in msg and os.listdir(b.ruta) == []


def test_cli_solicitar_pasa_las_opciones_tal_cual(b, monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli.catalogo, "entorno_real", lambda grupo: _env())
    assert cli.main(["solicitar", USERMOD, "-aG", "sudo", "juan"]) == 0
    (nombre,) = os.listdir(b.ruta)
    assert json.load(open(os.path.join(b.ruta, nombre)))["argv"] == [USERMOD, "-aG", "sudo", "juan"]
    assert "Traceback" not in capsys.readouterr().err


def test_solicitar_con_surrogate_rechazo_claro_sin_dejar_nada(b):
    codigo, msg = buzon.solicitar([USERADD, "-c", "x" + chr(0xDCFF), "nuevo"], _env())
    assert codigo == 1 and msg.startswith("Solicitud rechazada:")
    assert os.listdir(b.ruta) == []


def test_cli_solicitar_con_surrogate_da_1_sin_traceback(b, monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli.catalogo, "entorno_real", lambda grupo: _env())
    assert cli.main(["solicitar", USERADD, "-c", "x" + chr(0xDCFF), "nuevo"]) == 1
    cap = capsys.readouterr()
    assert "Traceback" not in cap.err and "Solicitud rechazada" in cap.out + cap.err
    assert os.listdir(b.ruta) == []


def test_cli_solicitar_como_root_y_sin_argumentos_da_1(b, monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.main(["solicitar", USERMOD, "-aG", "sudo", "juan"]) == 1
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert cli.main(["solicitar"]) == 1
    assert os.listdir(b.ruta) == []


# --- ingesta: el solicitante es el dueno ---------------------------------------------------------

def test_solicitante_es_el_dueno_del_fichero_no_el_json(b):
    dejar(b, {"argv": argv_ok(), "solicitante": "ana", "uid": 1001}, uid=1000)
    res = buzon.pasada(b.ctx)
    (s,) = solicitudes()
    assert (s["solicitante_uid"], s["solicitante_nombre"], s["estado"]) == (1000, "juan", "pendiente")
    assert s["argv"] == [USERADD, "-c", "nombre0", "--", "nuevo0"] and len(res.ingeridas) == 1


def test_ingesta_borra_el_fichero_y_deja_trabajo_vacio(b):
    dejar(b, {"argv": argv_ok()})
    buzon.pasada(b.ctx)
    assert os.listdir(b.ruta) == [] and os.listdir(rutas.TRABAJO) == []


def test_ingesta_revalida_con_el_catalogo_y_guarda_el_argv_normalizado(b):
    dejar(b, {"argv": [USERMOD, "-aG", "sudo", "ana"]})
    buzon.pasada(b.ctx)
    (s,) = solicitudes()
    assert s["argv"] == [USERMOD, "-aG", "sudo", "--", "ana"] and s["severidad"] == "critico"
    assert s["hash_argv"]


def test_ingesta_escribe_solicitud_recibida_en_el_log(b):
    dejar(b, {"argv": argv_ok()})
    buzon.pasada(b.ctx)
    (entrada,) = [json.loads(l)["hallazgo"] for l in open(rutas.LOG)]
    assert entrada["severidad"] == "normal" and entrada["regla"] == "SOLICITUD-RECIBIDA"
    assert "juan" in entrada["detalle"] and auditlog.verificar(rutas.LOG)[0]


# --- ingesta: rechazos ---------------------------------------------------------------------------

def _una_descartada(b, motivo, uid=1000):
    res = buzon.pasada(b.ctx)
    assert solicitudes() == [] and res.ingeridas == []
    assert list(res.descartes) == [motivo], res.descartes
    assert os.listdir(b.ruta) == []  # lo descartado tambien se elimina del buzon
    return res


def test_rechaza_fifo_sin_bloquearse(b):
    os.mkfifo(os.path.join(b.ruta, "fifo"), 0o600)
    _una_descartada(b, "no es fichero regular")


def test_rechaza_enlace_simbolico(b, tmp_path):
    secreto = tmp_path / "secreto.json"
    secreto.write_text(json.dumps({"argv": argv_ok()}))
    os.symlink(secreto, os.path.join(b.ruta, "enlace"))
    _una_descartada(b, "enlace simbolico")
    assert secreto.exists()  # solo se borra el enlace


def test_rechaza_enlaces_duros(b, tmp_path):
    ajeno = tmp_path / "ajeno.json"  # fichero de otro que el atacante enlaza dentro del buzon
    ajeno.write_text(json.dumps({"argv": argv_ok()}))
    os.link(ajeno, os.path.join(b.ruta, "enlace-duro"))
    _una_descartada(b, "enlace duro")
    assert ajeno.exists()


def test_rechaza_mas_de_4kib(b):
    dejar(b, b"x" * 5000)
    _una_descartada(b, "mas de 4 KiB")


def test_lee_como_mucho_4097_bytes_una_vez(b, monkeypatch):
    lecturas = []
    real = os.read
    monkeypatch.setattr(buzon.os, "read", lambda fd, n: lecturas.append(n) or real(fd, n))
    dejar(b, {"argv": argv_ok()})
    buzon.pasada(b.ctx)
    assert lecturas == [4097]


def test_mas_de_4kib_aunque_fstat_diga_menos(b):
    dejar(b, b"x" * 5000)
    real = b.ctx.fstat
    b.ctx.fstat = lambda fd: SimpleNamespace(**{**vars(real(fd)), "st_size": 10})
    _una_descartada(b, "mas de 4 KiB")


def test_rechaza_dueno_root(b):
    dejar(b, {"argv": argv_ok()}, uid=0)
    _una_descartada(b, "dueno root")


@pytest.mark.parametrize("uid, motivo", [
    (1002, "dueno sin shell interactiva"),  # nologin
    (1003, "dueno sin shell interactiva"),  # false
    (500, "dueno no es cuenta humana (UID bajo)"),
    (65534, "dueno no es cuenta humana (UID bajo)"),
    (4242, "dueno sin cuenta en passwd"),  # huerfano
])
def test_rechaza_dueno_sin_cuenta_humana(b, uid, motivo):
    dejar(b, {"argv": argv_ok()}, uid=uid)
    _una_descartada(b, motivo)


@pytest.mark.parametrize("contenido", [b"no es json", b"[1, 2]", b'{"sin": "argv"}', b'{"argv": "texto"}', b"\xff\xfe"])
def test_rechaza_json_invalido(b, contenido):
    dejar(b, contenido)
    res = buzon.pasada(b.ctx)
    assert solicitudes() == [] and res.descartes in ({"JSON invalido": 1}, {"fuera del catalogo": 1})


@pytest.mark.parametrize("argv", [
    ["/bin/ls"], [USERMOD, "-aG", "sudo", "root"], [USERADD, "-o", "-u", "0", "x"], [USERMOD, "-aG", "devs", "inexistente"],
])
def test_rechaza_argv_fuera_del_catalogo(b, argv):
    dejar(b, {"argv": argv})
    _una_descartada(b, "fuera del catalogo")


def test_rechaza_caracteres_de_formato_en_argumentos(b):
    dejar(b, {"argv": [USERADD, "-c", "ok\N{RIGHT-TO-LEFT OVERRIDE}gpj", "nuevo"]})  # bidi: no lo ve el catalogo, si el saneado
    _una_descartada(b, "caracteres de control")


def test_ingesta_no_revalida_con_el_json_sino_desde_cero(b):
    dejar(b, {"argv": argv_ok(), "severidad": "normal", "estado": "ejecutada"})
    buzon.pasada(b.ctx)
    (s,) = solicitudes()
    assert s["estado"] == "pendiente"


# --- tope, alertas agregadas, limites ------------------------------------------------------------

def test_tope_de_5_pendientes_por_uid(b):
    for i in range(7):
        dejar(b, {"argv": argv_ok(i)}, uid=1000)
    dejar(b, {"argv": argv_ok(50)}, uid=1001)
    res = buzon.pasada(b.ctx)
    por_uid = [s["solicitante_uid"] for s in solicitudes()]
    assert por_uid.count(1000) == 5 and por_uid.count(1001) == 1
    assert res.descartes == {"tope de 5 pendientes por uid": 2}
    dejar(b, {"argv": argv_ok(99)}, uid=1000)  # el tope cuenta tambien las de pasadas anteriores
    buzon.pasada(b.ctx)
    assert [s["solicitante_uid"] for s in solicitudes()].count(1000) == 5


def test_alertas_de_descarte_agregadas_por_uid_y_pasada(b):
    for _ in range(3):
        dejar(b, b"basura", uid=1000)
    dejar(b, {"argv": ["/bin/ls"]}, uid=1000)
    dejar(b, b"basura", uid=1001)
    res = buzon.pasada(b.ctx)
    assert len(res.hallazgos) == 2  # una por uid, no una por fichero
    h = {x["huella"].split(":")[1]: x for x in res.hallazgos}
    assert set(h) == {"1000", "1001"}
    assert all(x["regla"] == "BUZON-DESCARTE" and x["severidad"] == "sospechoso" for x in res.hallazgos)
    assert "4 fichero(s)" in h["1000"]["detalle"] and "JSON invalido: 3" in h["1000"]["detalle"]
    assert "basura" not in json.dumps(res.hallazgos)  # nada escrito por el solicitante


def test_pasada_sin_descartes_no_alerta_y_duplicados_no_son_alerta(b):
    dejar(b, {"argv": argv_ok()})
    assert buzon.pasada(b.ctx).hallazgos == []
    dejar(b, {"argv": argv_ok()})  # misma peticion pendiente: se descarta sin alerta
    res = buzon.pasada(b.ctx)
    assert res.descartes == {"duplicada": 1} and res.hallazgos == [] and len(solicitudes()) == 1


def test_maximo_200_ficheros_por_pasada(b):
    for i in range(7):
        dejar(b, b"basura", uid=1000 + (i % 2))
    res = buzon.pasada(b.ctx, max_ficheros=5)
    assert sum(res.descartes.values()) == 5 and len(os.listdir(b.ruta)) == 2
    assert any("proxima pasada" in a for a in res.avisos)
    assert buzon.MAX_FICHEROS == 200


def test_alertas_llegan_a_los_canales_desde_el_cli(b, monkeypatch, capsys):
    dejar(b, b"basura", uid=1000)
    dejar(b, {"argv": argv_ok()}, uid=1001)
    lotes = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(buzon, "contexto_real", lambda grupo, log=None: b.ctx)
    monkeypatch.setattr(cli, "_crear_notificadores", lambda cfg, syslog: [("fake", SimpleNamespace(enviar_lote=lotes.append))])
    assert cli.main(["pendientes"]) == 0
    assert [h["regla"] for h in lotes[0]] == ["BUZON-DESCARTE"]
    salida = capsys.readouterr().out
    assert "Ingeridas: 1" in salida and "Descartadas: 1" in salida and "JSON invalido: 1" in salida
    assert "#1  ana" in salida and "[sospechoso]" in salida and "nuevo0" in salida
    reglas = [json.loads(l)["hallazgo"]["regla"] for l in open(rutas.LOG)]
    assert sorted(reglas) == ["BUZON-DESCARTE", "SOLICITUD-RECIBIDA"]


# --- ctime, idempotencia -------------------------------------------------------------------------

def _ahora():
    return datetime.now(timezone.utc)


def test_plazo_usa_ctime_y_no_mtime(b):
    # mtime de hace 30 dias (el dueno puede fijarlo a mano): no influye; ctime simulado de hace 3 dias: si
    n = dejar(b, {"argv": argv_ok()}, ctime=_ahora() - timedelta(days=3))
    viejo = (_ahora() - timedelta(days=30)).timestamp()
    os.utime(os.path.join(b.ruta, n), (viejo, viejo))
    buzon.pasada(b.ctx)
    (s,) = solicitudes()
    caduca = datetime.strptime(s["caduca"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    restante = caduca - _ahora()
    assert timedelta(days=4, minutes=-1) < restante < timedelta(days=4, minutes=1)


def test_mtime_antiguo_con_ctime_reciente_se_ingiere(b):
    n = dejar(b, {"argv": argv_ok()})
    viejo = (_ahora() - timedelta(days=30)).timestamp()
    os.utime(os.path.join(b.ruta, n), (viejo, viejo))
    buzon.pasada(b.ctx)
    assert len(solicitudes()) == 1


def test_ctime_de_hace_mas_de_7_dias_se_descarta_sin_alerta(b):
    dejar(b, {"argv": argv_ok()}, ctime=_ahora() - timedelta(days=8))
    res = buzon.pasada(b.ctx)
    assert solicitudes() == [] and res.descartes == {"demasiado antigua (mas de 7 dias)": 1} and res.hallazgos == []


def test_ctime_de_hace_6_dias_se_ingiere(b):
    dejar(b, {"argv": argv_ok()}, ctime=_ahora() - timedelta(days=6))
    buzon.pasada(b.ctx)
    assert len(solicitudes()) == 1


def test_ctime_futuro_se_acota_a_ahora(b):
    dejar(b, {"argv": argv_ok()}, ctime=_ahora() + timedelta(days=30))
    buzon.pasada(b.ctx)
    (s,) = solicitudes()
    caduca = datetime.strptime(s["caduca"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    assert caduca - _ahora() < timedelta(days=7, seconds=5)


def test_dos_pasadas_no_duplican(b):
    dejar(b, {"argv": argv_ok()})
    buzon.pasada(b.ctx)
    res = buzon.pasada(b.ctx)
    assert len(solicitudes()) == 1 and res.ingeridas == [] and len(res.pendientes) == 1


def test_fallo_al_borrar_tras_insertar_no_duplica(b, monkeypatch):
    dejar(b, {"argv": argv_ok()})
    with monkeypatch.context() as m:
        def falla(*a, **k):
            raise OSError(5, "Input/output error")
        m.setattr(buzon.os, "unlink", falla)
        res = buzon.pasada(b.ctx)
    assert len(solicitudes()) == 1 and res.avisos and len(os.listdir(rutas.TRABAJO)) == 1
    res = buzon.pasada(b.ctx)  # recoge lo que quedo en TRABAJO y no lo vuelve a insertar
    assert len(solicitudes()) == 1 and os.listdir(rutas.TRABAJO) == [] and res.hallazgos == []


def test_fallo_antes_del_insert_se_recupera_sin_duplicar(b, monkeypatch):
    dejar(b, {"argv": argv_ok()})
    with monkeypatch.context() as m:
        def falla(*a, **k):
            raise sqlite3.OperationalError("database is locked")
        m.setattr(Solicitudes, "crear", falla)
        res = buzon.pasada(b.ctx)
    assert solicitudes() == [] and res.avisos and len(os.listdir(rutas.TRABAJO)) == 1
    buzon.pasada(b.ctx)
    assert len(solicitudes()) == 1 and os.listdir(rutas.TRABAJO) == []


def test_fichero_sustituido_entre_lectura_y_renombrado_se_descarta(b, monkeypatch):
    dejar(b, {"argv": argv_ok()})
    real = os.rename

    def cambiazo(origen, destino, **kw):
        os.unlink(origen, dir_fd=kw["src_dir_fd"])  # el dueno borra y crea otro con el mismo nombre
        fd = os.open(origen, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=kw["src_dir_fd"])
        os.write(fd, json.dumps({"argv": argv_ok(7)}).encode())
        os.close(fd)
        real(origen, destino, **kw)

    monkeypatch.setattr(buzon.os, "rename", cambiazo)
    res = buzon.pasada(b.ctx)
    assert solicitudes() == [] and res.descartes == {"fichero sustituido durante la ingesta": 1}
    assert os.listdir(rutas.TRABAJO) == [] and os.listdir(b.ruta) == []


def _crudas():
    """Lee la tabla sin pasar por Solicitudes (que rechazaria las vencidas al acceder)."""
    con = sqlite3.connect(rutas.DB)
    con.row_factory = sqlite3.Row
    return {f["id"]: dict(f) for f in con.execute("SELECT * FROM solicitudes")}


def test_pendientes_rechaza_vencidas_al_acceder_y_no_toca_ejecutando(b):
    """La pasada no rechaza por si misma: lo hace Solicitudes en el primer acceso, y el callback del buzon lo
    audita (SOLICITUD-RECHAZADA-AUTO) y actualiza el estado del usuario. Nunca pasa a incierta."""
    vieja = Solicitudes(rutas.DB, reloj=lambda: _ahora() - timedelta(days=8))
    vencida = vieja.crear("operacion", 1000, "juan", "normal", argv=argv_ok(1))
    hace_media_hora = Solicitudes(rutas.DB, reloj=lambda: _ahora() - timedelta(minutes=30))
    colgada = hace_media_hora.crear("operacion", 1001, "ana", "normal", argv=argv_ok(2))
    assert hace_media_hora.pasar_a_ejecutando(colgada, por="admin")  # mas alla del plazo de incierta
    assert _crudas()[vencida]["estado"] == "pendiente"
    res = buzon.pasada(b.ctx)
    filas = _crudas()
    assert filas[vencida]["estado"] == "rechazada" and filas[vencida]["decidida_por"] == "sistema"
    assert filas[colgada]["estado"] == "ejecutando"
    assert res.pendientes == [] and res.avisos == []
    (entrada,) = [json.loads(l)["hallazgo"] for l in open(rutas.LOG)]
    assert entrada["regla"] == buzon.REGLA_RECHAZADA_AUTO and entrada["severidad"] == "normal"
    assert f"#{vencida}" in entrada["detalle"] and "mas de 7 dias" in entrada["detalle"]
    assert [c[1] for c in b.chowns] == [1000] and os.listdir(rutas.ESTADO) == ["1000.json"]
    (registro,) = json.load(open(os.path.join(rutas.ESTADO, "1000.json")))["solicitudes"]
    assert registro["id"] == vencida and registro["estado"] == "rechazada"
    buzon.pasada(b.ctx)  # la segunda pasada no repite el rechazo ni la auditoria
    assert len(open(rutas.LOG).readlines()) == 1 and len(b.chowns) == 1
    assert "incierta" not in buzon.formatear(res)


def test_fallo_del_log_en_rechazo_auto_no_interrumpe_la_pasada(b):
    vieja = Solicitudes(rutas.DB, reloj=lambda: _ahora() - timedelta(days=8))
    vencida = vieja.crear("operacion", 1000, "juan", "normal", argv=argv_ok(1))
    with open(rutas.LOG, "w") as f:
        f.write("basura\n")  # log corrupto: registrar lanza
    dejar(b, {"argv": argv_ok(3)}, uid=1001)
    res = buzon.pasada(b.ctx)
    assert _crudas()[vencida]["estado"] == "rechazada" and len(res.ingeridas) == 1
    assert any("log de auditoria" in a for a in res.avisos)


# --- saneado -------------------------------------------------------------------------------------

def test_sanear_quita_control_esc_y_limita():
    assert buzon.sanear("a\x1b[31mrojo\x1b[0m\x07b\nc\x00d\te") == "arojobcde"
    assert buzon.sanear("x\x1b]0;titulo falso\x07y\x1b]8;;http://e\x1b\\z") == "xyz"
    assert buzon.sanear("a\N{RIGHT-TO-LEFT OVERRIDE}b\N{ZERO WIDTH SPACE}c\x85d\N{LINE SEPARATOR}e") == "abcde"
    assert buzon.sanear("\x1b") == "" and buzon.sanear("a\x1b") == "a"
    largo = buzon.sanear("a" * 1000, 50)
    assert len(largo) == 50 and largo.endswith("...")


def test_nombre_y_listado_saneados(b):
    b.ctx.getpwuid = lambda uid: SimpleNamespace(pw_name="a\x1b[31mn\x07a", pw_shell="/bin/bash")
    dejar(b, {"argv": argv_ok()})
    res = buzon.pasada(b.ctx)
    (s,) = solicitudes()
    assert s["solicitante_nombre"] == "ana"
    texto = buzon.formatear(res)
    assert "\x1b" not in texto and "\x07" not in texto and "#1  ana  [" in texto


def test_listado_sanea_lo_que_ya_estaba_en_la_base(b):
    Solicitudes(rutas.DB).crear("operacion", 1000, "mal\x1b[2Jo\n", "normal", argv=[USERADD, "\x1b[31m", "x\ny"])
    texto = buzon.formatear(buzon.pasada(b.ctx))
    assert "\x1b" not in texto and "malo" in texto
    assert len([l for l in texto.splitlines() if l.startswith("#1")]) == 1  # sin saltos de linea inyectados


# --- estado --------------------------------------------------------------------------------------

def test_escribir_estado_0400_chown_y_directorio_755(b):
    ruta = buzon.escribir_estado(1000, [{"id": 3, "estado": "pendiente", "fecha": "2026-01-01T00:00:00Z", "argv": ["no"]}],
                                 chown=lambda r, u, g: b.chowns.append((r, u, g)))
    assert stat.S_IMODE(os.stat(ruta).st_mode) == 0o400
    assert stat.S_IMODE(os.stat(rutas.ESTADO).st_mode) == 0o755
    assert os.path.basename(ruta) == "1000.json" and b.chowns[0][1:] == (1000, -1)
    assert json.load(open(ruta)) == {"uid": 1000, "solicitudes": [
        {"id": 3, "estado": "pendiente", "fecha": "2026-01-01T00:00:00Z"}]}  # solo id, estado y fecha
    buzon.escribir_estado(1000, [], chown=lambda *a: None)  # se puede reescribir un 0400
    assert json.load(open(ruta))["solicitudes"] == [] and os.listdir(rutas.ESTADO) == ["1000.json"]


def test_chown_fallido_no_deja_ficheros_a_medias(b):
    def falla(*a):
        raise PermissionError(1, "Operation not permitted")
    with pytest.raises(PermissionError):
        buzon.escribir_estado(1000, [], chown=falla)
    assert os.listdir(rutas.ESTADO) == []


def test_ingesta_escribe_estado_pendiente_por_uid(b):
    dejar(b, {"argv": argv_ok(1)}, uid=1000)
    dejar(b, {"argv": argv_ok(2)}, uid=1001)
    buzon.pasada(b.ctx)
    assert sorted(os.listdir(rutas.ESTADO)) == ["1000.json", "1001.json"]
    assert {c[1] for c in b.chowns} == {1000, 1001}
    doc = json.load(open(os.path.join(rutas.ESTADO, "1000.json")))
    assert [(s["id"], s["estado"]) for s in doc["solicitudes"]] == [(1, "pendiente")]


def test_mostrar_estado_y_sin_fichero(b, monkeypatch, capsys):
    assert buzon.mostrar_estado(1000) == (0, "No tienes solicitudes registradas.")
    dejar(b, {"argv": argv_ok()}, uid=1000)
    buzon.pasada(b.ctx)
    codigo, texto = buzon.mostrar_estado(1000)
    assert codigo == 0 and texto.startswith("#1  pendiente  20")
    monkeypatch.setattr(os, "getuid", lambda: 1000)
    assert cli.main(["estado"]) == 0
    assert "#1  pendiente" in capsys.readouterr().out


def test_mostrar_estado_no_sigue_enlaces_ni_acepta_basura(b, tmp_path):
    os.makedirs(rutas.ESTADO)
    os.symlink(tmp_path / "otro", os.path.join(rutas.ESTADO, "1000.json"))
    assert buzon.mostrar_estado(1000)[0] == 1
    os.unlink(os.path.join(rutas.ESTADO, "1000.json"))
    open(os.path.join(rutas.ESTADO, "1000.json"), "w").write("no json")
    codigo, texto = buzon.mostrar_estado(1000)
    assert codigo == 1 and "formato" in texto


# --- pendientes en el cli ------------------------------------------------------------------------

def test_pendientes_sin_root_da_1(b, monkeypatch, capsys):
    dejar(b, {"argv": argv_ok()})
    from conftest import entorno_admin
    monkeypatch.setattr(cli, "_entorno_roles", lambda: entorno_admin(uid=1000, euid=1000, sudo_uid=None, sudo_user=None))
    assert cli.main(["pendientes"]) == 1
    err = capsys.readouterr().err
    assert "root" in err and "Traceback" not in err
    assert len(os.listdir(b.ruta)) == 1  # no toco nada


def test_pendientes_con_buzon_mal_configurado_da_1_sin_traceback(b, monkeypatch, capsys):
    os.chmod(b.ruta, 0o777)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.main(["pendientes"]) == 1
    err = capsys.readouterr().err
    assert "1733" in err and "Traceback" not in err
