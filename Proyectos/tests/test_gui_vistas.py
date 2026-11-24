"""Vistas y controlador de la GUI (Fase 5, 5.2): logica de arranque y maquina de estados SIN pantalla.

Las pruebas de humo con Tk solo corren si hay tkinter y pantalla; ninguna otra abre ventanas.
"""
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

from bastionlx.gui import app, controlador as ct
from bastionlx.gui import cliente as c
from bastionlx.gui.estado import EstadoSesion
from bastionlx.gui.trabajo import Fallo, Trabajador

TOKEN = "K" * 40
SRC = Path(__file__).resolve().parent.parent / "src"


class Reloj:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


class ClienteFalso:
    def __init__(self, restringida=False):
        self.restringida = restringida
        self.fallos = {}  # metodo -> excepcion a lanzar
        self.llamadas = []
        self.cambio = {"estado": "ok"}

    def _ir(self, nombre, *args):
        self.llamadas.append(nombre)
        if nombre in self.fallos:
            raise self.fallos[nombre]

    def login(self, clave, codigo, timeout=30):
        self._ir("login")
        return TOKEN

    def sesion(self, token, timeout=30):
        self._ir("sesion")
        return {"usuario": "admin1", "restringida": self.restringida,
                "segundos_inactividad_restantes": 900, "segundos_maximo_restantes": 14400}

    def logout(self, token, todas=False, timeout=30):
        self._ir("logout")

    def cambiar_clave(self, token, actual, nueva, rep, timeout=30):
        self._ir("cambiar_clave")
        return self.cambio


def montar(restringida=False):
    reloj = Reloj()
    cli = ClienteFalso(restringida)
    return ct.Controlador(cli, EstadoSesion(), reloj), cli, reloj


# ------------------------------------------------------------------ arranque

def test_se_niega_como_root():
    tk, ttk, error = app.comprobar_entorno(euid=lambda: 0, importar=lambda: (object(), object()),
                                           entorno={"DISPLAY": ":0"})
    assert tk is None and "root" in error


def test_mensaje_sin_tkinter():
    def sin_tk():
        raise ImportError("no hay")
    _, _, error = app.comprobar_entorno(euid=lambda: 1000, importar=sin_tk, entorno={"DISPLAY": ":0"})
    assert "python3-tk" in error


@pytest.mark.parametrize("entorno", [{}, {"DISPLAY": ""}])
def test_mensaje_sin_display(entorno):
    _, _, error = app.comprobar_entorno(euid=lambda: 1000, importar=lambda: (1, 2), entorno=entorno)
    assert "DISPLAY" in error


def test_entorno_correcto():
    assert app.comprobar_entorno(euid=lambda: 1000, importar=lambda: (1, 2), entorno={"DISPLAY": ":0"}) == (1, 2, None)


def test_main_sale_con_1_y_mensaje(capsys):
    assert app.main(euid=lambda: 0, importar=lambda: (1, 2), entorno={"DISPLAY": ":0"}) == 1
    err = capsys.readouterr()
    assert "root" in err.err and err.out == ""
    assert app.main(euid=lambda: 1000, importar=lambda: (1, 2), entorno={}) == 1
    assert "DISPLAY" in capsys.readouterr().err


def test_importar_no_carga_tkinter():
    codigo = ("import sys; sys.path.insert(0, sys.argv[1]);"
              "import bastionlx.gui.cliente, bastionlx.gui.estado, bastionlx.gui.controlador, bastionlx.gui.trabajo;"
              "import bastionlx.gui.app, bastionlx.gui.vistas.login, bastionlx.gui.vistas.restringida,"
              "bastionlx.gui.vistas.principal;"
              "sys.exit(1 if any(m == 'tkinter' or m.startswith('tkinter.') for m in sys.modules) else 0)")
    r = subprocess.run([sys.executable, "-c", codigo, str(SRC)], capture_output=True, text=True,
                       env={"PATH": "/usr/bin:/bin"}, check=False)
    assert r.returncode == 0, r.stderr


# ------------------------------------------------------------------ controlador

def test_login_correcto_normal_va_a_principal():
    ctl, cli, _ = montar(False)
    t = ctl.iniciar_sesion("c", "123456")
    assert t.pantalla == ct.PRINCIPAL and t.exito and ctl.estado.abierta and ctl.estado.usuario == "admin1"
    assert cli.llamadas == ["login", "sesion"]


def test_login_correcto_restringida_va_a_restringida():
    ctl, _, _ = montar(True)
    assert ctl.iniciar_sesion("c", "123456").pantalla == ct.RESTRINGIDA


@pytest.mark.parametrize("exc,texto", [(c.CredencialesIncorrectas("credenciales incorrectas"), "credenciales incorrectas"),
                                       (c.CuentaBloqueada("cuenta bloqueada hasta 10:35 UTC"),
                                        "cuenta bloqueada hasta 10:35 UTC"),
                                       (c.SudoNoDisponible(c.MSG_SUDO), c.MSG_SUDO),
                                       (c.TiempoAgotado("tarde"), "tarde")])
def test_login_fallido_vuelve_al_login_con_el_mensaje(exc, texto):
    ctl, cli, _ = montar()
    cli.fallos["login"] = exc
    t = ctl.iniciar_sesion("c", "123456")
    assert t.pantalla == ct.LOGIN and t.mensaje == texto and not ctl.estado.abierta


def test_si_sesion_falla_tras_login_se_descarta_el_token():
    ctl, cli, _ = montar()
    cli.fallos["sesion"] = c.ErrorNucleo("roto")
    t = ctl.iniciar_sesion("c", "123456")
    assert t.pantalla == ct.LOGIN and t.mensaje == "roto" and not ctl.estado.abierta
    assert "logout" in cli.llamadas  # mejor esfuerzo para no dejar sesion huerfana


def test_sesion_sin_sesion_tras_login():
    ctl, cli, _ = montar()
    cli.fallos["sesion"] = c.SinSesion(c.MSG_SIN_SESION)
    t = ctl.iniciar_sesion("c", "123456")
    assert t.pantalla == ct.LOGIN and not ctl.estado.abierta


def test_excepcion_inesperada_en_login_es_generica():
    ctl, cli, _ = montar()
    cli.fallos["login"] = RuntimeError("secreto-en-la-traza")
    t = ctl.iniciar_sesion("c", "123456")
    assert t.pantalla == ct.LOGIN and t.mensaje == ct.MSG_INESPERADO and "secreto" not in t.mensaje


def test_accion_con_exito_toca_el_estado():
    ctl, _, reloj = montar()
    ctl.iniciar_sesion("c", "123456")
    reloj.t += 600
    t = ctl.ejecutar_accion(lambda cli, tok: ("hecho", tok == TOKEN))
    assert t.exito and t.valor == ("hecho", True) and t.pantalla == ct.PRINCIPAL
    assert ctl.estado.restante(reloj.t)[0] == 900


def test_accion_refrescar_llama_a_sesion():
    ctl, cli, _ = montar()
    ctl.iniciar_sesion("c", "123456")
    cli.llamadas.clear()
    ctl.ejecutar_accion(lambda a, b: 1, refrescar=True)
    assert cli.llamadas == ["sesion"]
    ctl.ejecutar_accion(lambda a, b: 1)
    assert cli.llamadas == ["sesion"]  # sin refrescar no se llama a sesion


def test_accion_sin_sesion_vuelve_al_login():
    ctl, _, _ = montar()
    ctl.iniciar_sesion("c", "123456")

    def accion(cli, tok):
        raise c.SinSesion(c.MSG_SIN_SESION)
    t = ctl.ejecutar_accion(accion)
    assert t.pantalla == ct.LOGIN and t.mensaje == "Sesion caducada o cerrada: entra de nuevo"
    assert not ctl.estado.abierta and ctl.estado.token == ""


@pytest.mark.parametrize("exc", [c.SudoNoDisponible(c.MSG_SUDO), c.TiempoAgotado("tarde"), c.ErrorNucleo("x")])
def test_accion_con_error_comun_mantiene_pantalla(exc):
    ctl, _, _ = montar()
    ctl.iniciar_sesion("c", "123456")

    def accion(cli, tok):
        raise exc
    t = ctl.ejecutar_accion(accion)
    assert t.pantalla == ct.PRINCIPAL and t.mensaje == str(exc) and not t.exito and ctl.estado.abierta


def test_accion_inesperada_descarta_el_token():
    ctl, _, _ = montar()
    ctl.iniciar_sesion("c", "123456")

    def accion(cli, tok):
        raise ValueError(tok)
    t = ctl.ejecutar_accion(accion)
    assert t.pantalla == ct.LOGIN and TOKEN not in t.mensaje and not ctl.estado.abierta


def test_accion_sin_estado_abierto():
    ctl, _, _ = montar()
    assert ctl.ejecutar_accion(lambda a, b: 1).pantalla == ct.LOGIN


def test_contador_a_cero_vuelve_al_login():
    ctl, _, reloj = montar()
    ctl.iniciar_sesion("c", "123456")
    assert ctl.tick() is None
    reloj.t += 900
    t = ctl.tick()
    assert t.pantalla == ct.LOGIN and t.mensaje == ct.MSG_CADUCADA and not ctl.estado.abierta
    assert ctl.tick() is None


def test_maximo_absoluto_aunque_haya_actividad():
    ctl, _, reloj = montar()
    ctl.iniciar_sesion("c", "123456")
    for _ in range(17):
        reloj.t += 800
        ctl.ejecutar_accion(lambda a, b: 1)
        assert ctl.tick() is None
    reloj.t += 800
    assert ctl.tick().pantalla == ct.LOGIN


def test_tick_no_llama_al_nucleo():
    ctl, cli, reloj = montar()
    ctl.iniciar_sesion("c", "123456")
    cli.llamadas.clear()
    for _ in range(5):
        reloj.t += 10
        ctl.tick()
        ctl.texto_cuenta()
    assert cli.llamadas == []


def test_cambiar_clave_correcta_vuelve_al_login_con_mensaje():
    ctl, _, _ = montar(True)
    ctl.iniciar_sesion("c", "123456")
    t = ctl.cambiar_clave("a", "n", "n")
    assert t.pantalla == ct.LOGIN and t.mensaje == "Contrasena cambiada. Entra de nuevo." and not ctl.estado.abierta


def test_cambiar_clave_con_error_muestra_el_motivo():
    ctl, cli, _ = montar(True)
    ctl.iniciar_sesion("c", "123456")
    cli.cambio = {"estado": "error", "motivo": "las contrasenas no coinciden"}
    t = ctl.cambiar_clave("a", "n", "x")
    assert t.pantalla == ct.RESTRINGIDA and t.mensaje == "las contrasenas no coinciden" and ctl.estado.abierta


def test_cambiar_clave_sin_sesion():
    ctl, cli, _ = montar(True)
    ctl.iniciar_sesion("c", "123456")
    cli.fallos["cambiar_clave"] = c.SinSesion(c.MSG_SIN_SESION)
    t = ctl.cambiar_clave("a", "n", "n")
    assert t.pantalla == ct.LOGIN and not ctl.estado.abierta


def test_cerrar_sesion_siempre_descarta_el_token():
    for exc, msg in ((None, ct.MSG_CERRADA), (c.SinSesion("x"), ct.MSG_CERRADA),
                     (c.TiempoAgotado("t"), ct.MSG_CIERRE_NO_CONFIRMADO)):
        ctl, cli, _ = montar()
        ctl.iniciar_sesion("c", "123456")
        if exc:
            cli.fallos["logout"] = exc
        t = ctl.cerrar_sesion(todas=True)
        assert t.pantalla == ct.LOGIN and t.mensaje == msg and not ctl.estado.abierta


def test_cerrar_ventana_borra_el_token_aunque_falle_el_logout():
    ctl, cli, _ = montar()
    ctl.iniciar_sesion("c", "123456")
    cli.fallos["logout"] = RuntimeError("x")
    ctl.cerrar_ventana()
    assert not ctl.estado.abierta and cli.llamadas[-1] == "logout"
    ctl.cerrar_ventana()  # sin sesion: no llama al nucleo
    assert cli.llamadas.count("logout") == 1


def test_formato_de_cuenta_atras():
    assert ct.formatear_cuenta(900, 14400) == "Inactividad: 15:00  Maximo: 4:00:00"
    assert ct.formatear_cuenta(65, 3725) == "Inactividad: 01:05  Maximo: 1:02:05"


def test_repr_sin_token():
    ctl, _, _ = montar()
    ctl.iniciar_sesion("c", "123456")
    assert TOKEN not in repr(ctl) and TOKEN not in repr(ctl.estado)


# ------------------------------------------------------------------ hilo de trabajo

def test_trabajador_serializa_y_devuelve_por_cola():
    import threading
    tr = Trabajador()
    orden, hilos = [], set()
    for i in range(3):
        tr.enviar(lambda i=i: (hilos.add(threading.get_ident()), i)[1], orden.append)
    tr.enviar(lambda: 1 / 0, orden.append)
    esperado = 4
    import time
    limite = time.monotonic() + 5
    while len(orden) < esperado and time.monotonic() < limite:
        tr.recoger()
        time.sleep(0.01)
    assert orden[:3] == [0, 1, 2] and isinstance(orden[3], Fallo)
    assert len(hilos) == 1 and threading.get_ident() not in hilos


# ------------------------------------------------------------------ humo con Tk (solo con pantalla)

_HAY_TK = importlib.util.find_spec("tkinter") is not None
_HAY_PANTALLA = bool(os.environ.get("DISPLAY"))


@pytest.mark.skipif(not (_HAY_TK and _HAY_PANTALLA), reason="requiere tkinter y una pantalla (DISPLAY)")
def test_humo_vistas():
    import tkinter as tk
    from tkinter import ttk
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no se pudo abrir la pantalla")
    try:
        root.withdraw()
        ctl, _, _ = montar(False)
        ventana = app.Aplicacion(tk, ttk, root, ctl, Trabajador(), "usuario")
        assert root.title() == "bastionlx"
        t = ctl.iniciar_sesion("c", "123456")
        ventana._aplicar(t)
        assert ventana._pantalla == ct.PRINCIPAL
        assert list(ventana._vista.pestanas) == ["Solicitudes", "Historico", "Sistema", "Cuenta"]
        ventana._aplicar(ctl.cerrar_sesion())
        assert ventana._pantalla == ct.LOGIN
        ctl2, _, _ = montar(True)
        ventana.controlador = ctl2
        ventana._aplicar(ctl2.iniciar_sesion("c", "123456"))
        assert ventana._pantalla == ct.RESTRINGIDA
    finally:
        root.destroy()
