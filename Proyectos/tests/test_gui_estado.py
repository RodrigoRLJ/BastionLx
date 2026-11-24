"""Estado de la sesion de la GUI (Fase 5, 5.2): reloj inyectado, sin pantalla."""
import pytest

from bastionlx.bastionado import sesiones
from bastionlx.gui import estado as e
from bastionlx.gui.estado import EstadoSesion

TOKEN = "S" * 40
DATOS = {"usuario": "admin1", "restringida": False}


def abierto(ahora=1000.0, datos=DATOS):
    s = EstadoSesion()
    s.abrir(TOKEN, dict(datos), ahora)
    return s


def test_constantes_iguales_al_nucleo():
    assert e.INACTIVIDAD == sesiones.INACTIVIDAD == 900
    assert e.MAXIMO_ABSOLUTO == sesiones.MAXIMO_ABSOLUTO == 14400


def test_abrir_y_cerrar_borran_todo():
    s = abierto()
    assert s.abierta and s.token == TOKEN and s.usuario == "admin1" and not s.restringida
    s.cerrar()
    assert not s.abierta and s.token == "" and s.usuario == "" and s.restringida is False
    assert s.restante(5000.0) == (0, 0)
    assert TOKEN not in str(vars(s))


def test_repr_y_str_sin_token():
    s = abierto()
    assert TOKEN not in repr(s) and TOKEN not in str(s)


def test_abrir_valida():
    for token in ("", None, 5):
        with pytest.raises(ValueError):
            EstadoSesion().abrir(token, dict(DATOS), 0.0)
    for datos in ({}, {"usuario": 1, "restringida": False}, {"usuario": "a", "restringida": "no"}):
        s = EstadoSesion()
        with pytest.raises(ValueError):
            s.abrir(TOKEN, datos, 0.0)
        assert not s.abierta
    s = EstadoSesion()
    with pytest.raises(ValueError):
        s.abrir(TOKEN, {**DATOS, "segundos_inactividad_restantes": -1, "segundos_maximo_restantes": 5}, 0.0)
    assert not s.abierta


def test_cuenta_atras():
    s = abierto(1000.0)
    assert s.restante(1000.0) == (900, 14400)
    assert s.restante(1100.0) == (800, 14300)
    assert s.restante(1000.0 + 900) == (0, 13500)
    assert s.restante(1000.0 + 20000) == (0, 0)  # nunca negativa
    assert s.restante(900.0) == (900, 14400)  # reloj hacia atras: no sobrepasa los plazos


def test_tocar_renueva_solo_la_inactividad():
    s = abierto(1000.0)
    s.tocar(1800.0)
    assert s.restante(1800.0) == (900, 13600)
    assert s.restante(2000.0) == (700, 13400)


def test_tocar_sin_sesion_no_hace_nada():
    s = EstadoSesion()
    s.tocar(10.0)
    assert not s.abierta


def test_caducada_por_inactividad_y_por_maximo():
    s = abierto(0.0)
    assert not s.caducada(899.0) and s.caducada(900.0)
    # con actividad constante, la inactividad no caduca pero el maximo absoluto si
    t = 0.0
    while t + 800 < 14400:
        t += 800
        s.tocar(t)
        assert not s.caducada(t)
    s.tocar(14399.0)
    assert not s.caducada(14399.0) and s.caducada(14400.0)


def test_sin_sesion_no_esta_caducada():
    assert not EstadoSesion().caducada(1e9)


def test_actualizar_desde_ajusta_con_numeros_reales():
    s = abierto(0.0)
    s.actualizar_desde({"restringida": False, "segundos_inactividad_restantes": 600,
                        "segundos_maximo_restantes": 3000}, 100.0)
    assert s.restante(100.0) == (600, 3000)
    assert s.restante(200.0) == (500, 2900)
    for malo in ({"restringida": 1}, {"restringida": False}, {"restringida": False,
                 "segundos_inactividad_restantes": -3, "segundos_maximo_restantes": 1},
                 {"restringida": False, "segundos_inactividad_restantes": 1.5, "segundos_maximo_restantes": 1}):
        with pytest.raises(ValueError):
            s.actualizar_desde(malo, 100.0)


def test_actualizar_desde_con_cero_caduca():
    s = abierto(0.0)
    s.actualizar_desde({"restringida": False, "segundos_inactividad_restantes": 0,
                        "segundos_maximo_restantes": 100}, 50.0)
    assert s.caducada(50.0)


def test_abrir_con_plazos_reales():
    s = abierto(500.0, {**DATOS, "restringida": True, "segundos_inactividad_restantes": 890,
                        "segundos_maximo_restantes": 14370})
    assert s.restringida and s.restante(500.0) == (890, 14370)


def test_reabrir_descarta_la_anterior():
    s = abierto(0.0)
    s.abrir("OTRO" * 10, {"usuario": "b", "restringida": True}, 10.0)
    assert s.token == "OTRO" * 10 and s.usuario == "b" and s.restringida
