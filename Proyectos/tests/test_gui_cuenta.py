"""Pestana Cuenta de la GUI (Fase 5, 5.6): cliente interactivo de totp-reiniciar, modelo, exclusion y despliegue.

Todo con factoria de procesos falsa, ejecutor falso y reloj inyectado: no hay sudo real ni pantalla. Las pruebas de
las vistas usan un Tk falso (sin ventanas); la prueba de humo con Tk real solo corre si hay tkinter y pantalla.
"""
import importlib.util
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from bastionlx.gui import app as app_mod
from bastionlx.gui import cliente as c
from bastionlx.gui import cliente_totp as ct
from bastionlx.gui import controlador as ctl_mod
from bastionlx.gui import cuenta as cu
from bastionlx.gui.estado import EstadoSesion

RAIZ = Path(__file__).resolve().parent.parent
DESP = RAIZ / "despliegue"
TOKEN = "T" * 20 + "abcdefghij_-0123456789"
CLAVE = "Clave-Secreta-77"
NUEVA = "Nueva-Secreta-88"
CODIGO = "123456"
SECRETO = "ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567"
BASE = ["/usr/bin/sudo", "-n", "--", "/opt/bastionlx/bin/bastionlx-env"]
ORDEN_TOTP = [*BASE, "totp-reiniciar", "--token-stdin"]
AJUSTES = {"paso_espera": 0.005, "espera_salida": 0.05, "espera_terminar": 0.05}


def js(**d):
    return json.dumps(d)


J_SECRETO = js(estado="secreto", secreto_agrupado=SECRETO)
J_OK = js(estado="ok")
J_ABORTADO = js(estado="abortado", motivo="no se confirmo el codigo: no se ha guardado ni cambiado nada")


def j_inc(n):
    return js(estado="codigo_incorrecto", intentos_restantes=n)


# ------------------------------------------------------------------ dobles


class Reloj:
    def __init__(self, t=1000.0, paso=0.0):
        self.t, self.paso = t, paso

    def __call__(self):
        v = self.t
        self.t += self.paso
        return v


class _Stdin:
    def __init__(self, proc):
        self.proc, self.cerrado = proc, False

    def write(self, texto):
        if self.cerrado:
            raise ValueError("I/O operation on closed file")
        for linea in texto.splitlines():
            self.proc.recibidas.append(linea)
            self.proc._reaccionar()

    def flush(self):
        if self.cerrado:
            raise ValueError("I/O operation on closed file")

    def close(self):
        if self.cerrado:
            return
        self.cerrado = True
        self.proc._stdin_cerrado()


class _Flujo:
    def __init__(self):
        self.q, self.cerrado = queue.Queue(), False

    def readline(self, limite=-1):
        item = self.q.get()
        return "" if item is None else item

    def close(self):
        self.cerrado = True


class ProcFalso:
    """Popen falso. `salidas`: {n lineas recibidas: (lineas de stdout, codigo de salida o None)}. Al cerrar stdin
    se comporta como el nucleo (responde `abortado` y sale con 1) salvo ignora_cierre (colgado)."""

    def __init__(self, salidas=None, al_cerrar=((J_ABORTADO,), 1), stderr="", ignora_cierre=False,
                 ignora_terminate=False):
        self.salidas, self.al_cerrar = dict(salidas or {}), al_cerrar
        self.ignora_cierre, self.ignora_terminate = ignora_cierre, ignora_terminate
        self.recibidas, self.returncode, self.terminado_por = [], None, None
        self.stdin, self.stdout, self.stderr = _Stdin(self), _Flujo(), _Flujo()
        self._fin = threading.Event()
        for linea in stderr.splitlines():
            self.stderr.q.put(linea + "\n")

    def _emitir(self, lineas, codigo):
        for linea in lineas:
            self.stdout.q.put(linea + "\n")
        if codigo is not None:
            self.salir(codigo)

    def _reaccionar(self):
        r = self.salidas.get(len(self.recibidas))
        if r is not None and self.returncode is None:
            self._emitir(*r)

    def _stdin_cerrado(self):
        if self.ignora_cierre or self.returncode is not None:
            return
        self._emitir(*self.al_cerrar)

    def salir(self, codigo):
        if self.returncode is None:
            self.returncode = codigo
            self.stdout.q.put(None)
            self.stderr.q.put(None)
            self._fin.set()

    def wait(self, timeout=None):
        if not self._fin.wait(timeout):
            raise subprocess.TimeoutExpired("proc", timeout)
        return self.returncode

    def poll(self):
        return self.returncode

    def terminate(self):
        if not self.ignora_terminate:
            self.terminado_por = "terminate"
            self.salir(-15)

    def kill(self):
        self.terminado_por = "kill"
        self.salir(-9)


class Fabrica:
    def __init__(self, *procs, error=None):
        self.procs, self.ordenes, self.error = list(procs), [], error

    def __call__(self, orden):
        self.ordenes.append(list(orden))
        if self.error:
            raise self.error
        return self.procs.pop(0)


def feliz(**kw):
    return ProcFalso({3: ([J_SECRETO], None), 4: ([J_OK], 0)}, **kw)


def hilos_totp():
    fin = time.monotonic() + 2
    while time.monotonic() < fin:
        vivos = [t for t in threading.enumerate() if t.name.startswith("bastionlx-gui-totp") and t.is_alive()]
        if not vivos:
            return []
        time.sleep(0.01)
    return vivos


def limpio(proc):
    """El proceso termino, stdin esta cerrado y no quedan hilos."""
    assert proc.returncode is not None and proc.stdin.cerrado
    assert hilos_totp() == []


def dialogo(proc, reloj=None, **ajustes):
    fab = Fabrica(proc)
    k = c.ClienteNucleo(lambda *a: (0, "", ""), fabrica_procesos=fab, reloj=reloj or Reloj(),
                        ajustes_totp={**AJUSTES, **ajustes})
    return k.totp_reiniciar(), fab


class Nucleo:
    """Ejecutor falso de los comandos de una sola orden (sesion, cambiar-clave, logout, login)."""

    def __init__(self):
        self.ordenes, self.entradas, self.respuestas = [], [], {}

    def __call__(self, orden, entrada, timeout):
        self.ordenes.append(list(orden))
        self.entradas.append(entrada)
        sub = orden[4]
        r = self.respuestas.get(sub)
        if callable(r):
            r = r(orden)
        if r is not None:
            return r
        if sub == "login":
            return 0, TOKEN + "\n", ""
        if sub == "sesion":
            return 0, js(usuario="admin1", restringida=False, segundos_inactividad_restantes=600,
                         segundos_maximo_restantes=7200) + "\n", ""
        if sub == "cambiar-clave":
            return 0, J_OK + "\n", ""
        return 0, "", ""

    def subs(self):
        return [o[4] for o in self.ordenes]


class AppFalsa:
    """Doble de la Aplicacion: mismas reglas de exclusion y mismo orden (transicion, cerrar vista, callback)."""

    def __init__(self, ctl, diferido=False):
        self.controlador, self.diferido = ctl, diferido
        self.reservado = self.ocupado = False
        self.pendiente, self.rechazadas, self.vista_cerrar = None, 0, None

    def _lanzar(self, tarea, al_terminar, reservada):
        if self.ocupado or reservada != self.reservado:
            self.rechazadas += 1
            return False
        self.ocupado = True
        if self.diferido:
            self.pendiente = (tarea, al_terminar)
            return True
        self._terminar(tarea(), al_terminar)
        return True

    def _terminar(self, t, al_terminar):
        self.ocupado = False
        if t.pantalla != ctl_mod.PRINCIPAL:  # cambio de pantalla: la vista se cierra antes del callback
            self.reservado = False
            if self.vista_cerrar:
                self.vista_cerrar()
        if al_terminar:
            al_terminar(t)

    def correr(self):
        tarea, al_terminar = self.pendiente
        self.pendiente = None
        self._terminar(tarea(), al_terminar)

    def ejecutar_accion(self, accion, al_terminar=None, refrescar=False):
        return self._lanzar(lambda: self.controlador.ejecutar_accion(accion, refrescar), al_terminar, False)

    def cambiar_clave(self, actual, nueva, repeticion, al_terminar=None):
        return self._lanzar(lambda: self.controlador.cambiar_clave(actual, nueva, repeticion), al_terminar, False)

    def totp_paso(self, paso, al_terminar=None):
        return self._lanzar(lambda: self.controlador.totp_paso(paso), al_terminar, True)

    def reservar(self):
        if self.ocupado or self.reservado:
            return False
        self.reservado = True
        return True

    def liberar(self):
        self.reservado = False


def montar(*procs, diferido=False, reloj=None):
    nucleo, reloj = Nucleo(), reloj or Reloj()
    fab = Fabrica(*procs)
    k = c.ClienteNucleo(nucleo, fabrica_procesos=fab, reloj=reloj, ajustes_totp=AJUSTES)
    ctl = ctl_mod.Controlador(k, EstadoSesion(), reloj)
    assert ctl.iniciar_sesion(CLAVE, CODIGO).exito
    nucleo.ordenes.clear(), nucleo.entradas.clear()
    app = AppFalsa(ctl, diferido)
    cambios = []
    cuenta = cu.ModeloCuenta(app, lambda: cambios.append(1))
    app.vista_cerrar = cuenta.cerrar
    return nucleo, ctl, app, cuenta, fab, reloj


def abrir_hasta_secreto(*procs, **kw):
    r = montar(*procs, **kw)
    m = r[3].abrir_totp()
    assert m is not None and m.continuar(CLAVE, CODIGO)
    return r, m


# ------------------------------------------------------------------ ordenes y protocolo


def test_ordenes_exactas_sesion_y_cambiar_clave_secretos_solo_por_stdin():
    nucleo = Nucleo()
    k = c.ClienteNucleo(nucleo)
    k.sesion(TOKEN)
    k.cambiar_clave(TOKEN, CLAVE, NUEVA, NUEVA)
    assert nucleo.ordenes[0] == [*BASE, "sesion", "--json", "--token-stdin"]
    assert nucleo.ordenes[1] == [*BASE, "cambiar-clave", "--token-stdin"]
    assert nucleo.entradas[0] == TOKEN + "\n"
    assert nucleo.entradas[1] == f"{TOKEN}\n{CLAVE}\n{NUEVA}\n{NUEVA}\n"  # las 4 lineas, en este orden
    for orden in nucleo.ordenes:
        assert all(s not in a for a in orden for s in (TOKEN, CLAVE, NUEVA))


def test_orden_totp_exacta_y_protocolo_de_lineas_en_orden():
    p = feliz()
    d, fab = dialogo(p)
    secreto = d.iniciar(TOKEN, CLAVE, CODIGO)
    assert secreto.valor == SECRETO
    assert d.confirmar("654321").estado == "ok"
    assert fab.ordenes == [ORDEN_TOTP]
    assert p.recibidas == [TOKEN, CLAVE, CODIGO, "654321"]
    assert all(s not in a for a in fab.ordenes[0] for s in (TOKEN, CLAVE, CODIGO, SECRETO))
    assert p.returncode == 0
    limpio(p)


def test_popen_real_sin_shell_entorno_minimo_y_tuberias(monkeypatch):
    capturado = {}

    class FalsoPopen:
        def __init__(self, orden, **kw):
            capturado["orden"], capturado["kw"] = orden, kw

    monkeypatch.setattr(ct.subprocess, "Popen", FalsoPopen)
    ct.proceso_real(list(ORDEN_TOTP))
    kw = capturado["kw"]
    assert capturado["orden"] == ORDEN_TOTP and isinstance(capturado["orden"], list)
    assert not kw["shell"] and kw["env"] == {"PATH": "/usr/bin:/bin", "LC_ALL": "C"} and kw["cwd"] == "/"
    assert kw["stdin"] == kw["stdout"] == kw["stderr"] == subprocess.PIPE and kw["text"] is True


def test_secreto_solo_al_llamador_ni_repr_ni_excepciones_ni_entorno():
    p = ProcFalso({3: ([J_SECRETO], None), 4: (["no es json " + SECRETO], None)})
    d, fab = dialogo(p)
    s = d.iniciar(TOKEN, CLAVE, CODIGO)
    for objeto in (s, d, [s], {"s": s}):
        assert SECRETO not in repr(objeto) and SECRETO not in str(objeto)
    assert "Secreto(***)" == repr(s) == str(s)
    with pytest.raises(c.SalidaInvalida) as e:
        d.confirmar("654321")
    assert SECRETO not in str(e.value) and SECRETO not in repr(e.value) and e.value.__cause__ is None
    assert SECRETO not in json.dumps(c.ENTORNO) and SECRETO not in " ".join(fab.ordenes[0])
    with pytest.raises(TypeError):
        import pickle
        pickle.dumps(s)
    s.borrar()
    assert s.valor == "" and not s
    limpio(p)


def test_un_codigo_correcto_a_la_primera_y_a_la_tercera():
    p = ProcFalso({3: ([J_SECRETO], None), 4: ([J_OK], 0)})
    d, _ = dialogo(p)
    d.iniciar(TOKEN, CLAVE, CODIGO)
    assert d.confirmar("111111") == ct.RespuestaTotp("ok")
    limpio(p)
    p = ProcFalso({3: ([J_SECRETO], None), 4: ([j_inc(2)], None), 5: ([j_inc(1)], None), 6: ([J_OK], 0)})
    d, _ = dialogo(p)
    d.iniciar(TOKEN, CLAVE, CODIGO)
    assert d.confirmar("000001") == ct.RespuestaTotp("codigo_incorrecto", 2)
    assert d.confirmar("000002") == ct.RespuestaTotp("codigo_incorrecto", 1)
    assert d.confirmar("333333").estado == "ok"
    assert p.recibidas[3:] == ["000001", "000002", "333333"] and d.intentos_usados == 3
    limpio(p)


def test_tres_codigos_incorrectos_abortan_sin_cambios():
    p = ProcFalso({3: ([J_SECRETO], None), 4: ([j_inc(2)], None), 5: ([j_inc(1)], None),
                   6: ([j_inc(0), J_ABORTADO], 1)})
    d, _ = dialogo(p)
    d.iniciar(TOKEN, CLAVE, CODIGO)
    d.confirmar("000001"), d.confirmar("000002")
    r = d.confirmar("000003")
    assert r.estado == "abortado" and "cambiado nada" in r.motivo and p.returncode == 1
    with pytest.raises(c.ErrorNucleo):  # no hay un cuarto intento
        d.confirmar("000004")
    assert p.recibidas[3:] == ["000001", "000002", "000003"]
    limpio(p)


def test_ok_con_codigo_de_salida_distinto_de_cero_es_contradictorio():
    p = ProcFalso({3: ([J_SECRETO], None), 4: ([J_OK], 1)})
    d, _ = dialogo(p)
    d.iniciar(TOKEN, CLAVE, CODIGO)
    with pytest.raises(c.SalidaInvalida):
        d.confirmar("111111")
    limpio(p)


def test_error_posterior_al_guardado_se_devuelve_como_error():
    p = ProcFalso({3: ([J_SECRETO], None), 4: ([js(estado="error", motivo="el secreto nuevo ya vale")], 1)})
    d, _ = dialogo(p)
    d.iniciar(TOKEN, CLAVE, CODIGO)
    r = d.confirmar("111111")
    assert r.estado == "error" and "ya vale" in r.motivo
    assert d.abortar().sin_cambios is False  # el ultimo estado no es `abortado`
    limpio(p)


@pytest.mark.parametrize("entrada", [
    ("", 0), ("no es json\n", 0), ('{"estado":"secreto"}', 0), ('{"estado":"secreto","secreto_agrupado":5}', 0),
    ('{"estado":"secreto","secreto_agrupado":"ABCD EFGH"}', 0), ('{"estado":"secreto","secreto_agrupado":"' +
                                                                  SECRETO.lower() + '"}', 0),
    ('["secreto"]', 0), ('{"estado":"ok"}', 0), ('{"estado":"error","motivo":5}', 0),
])
def test_salida_vacia_no_json_o_sin_el_secreto_es_error_y_nunca_continua(entrada):
    texto, _ = entrada
    p = ProcFalso({3: ([texto] if texto else [], None if texto else 1)})
    d, _ = dialogo(p)
    with pytest.raises(c.ErrorCliente) as e:
        d.iniciar(TOKEN, CLAVE, CODIGO)
    assert SECRETO not in str(e.value) and CLAVE not in str(e.value) and TOKEN not in str(e.value)
    assert p.recibidas == [TOKEN, CLAVE, CODIGO]  # nunca se envia un codigo de confirmacion
    limpio(p)
    with pytest.raises(c.ErrorNucleo):
        d.confirmar("111111")  # el dialogo ya no admite nada


@pytest.mark.parametrize("stderr,tipo", [
    ("no hay sesion: haz login", c.SinSesion), ("credenciales incorrectas", c.CredencialesIncorrectas),
    ("cuenta bloqueada hasta 12:34 UTC", c.CuentaBloqueada), ("sudo: a password is required", c.SudoNoDisponible),
    ("sesion restringida: solo puedes ejecutar 'cambiar-clave'", c.ErrorNucleo),
])
def test_clasificacion_de_errores_de_la_fase_a(stderr, tipo):
    p = ProcFalso({3: ([], 1)}, stderr=stderr + f" {CLAVE}")
    d, _ = dialogo(p)
    with pytest.raises(tipo) as e:
        d.iniciar(TOKEN, CLAVE, CODIGO)
    assert type(e.value) is tipo and CLAVE not in str(e.value)
    limpio(p)


def test_rechazo_con_json_de_error_y_puerta_sin_sesion_con_stdout_vacio():
    p = ProcFalso({3: ([js(estado="error", motivo="credenciales incorrectas")], 1)})
    d, _ = dialogo(p)
    with pytest.raises(c.CredencialesIncorrectas):
        d.iniciar(TOKEN, CLAVE, CODIGO)
    p = ProcFalso({1: ([], 1)}, stderr="no hay sesion: haz login")  # la puerta rechaza tras leer el token
    d, _ = dialogo(p)
    with pytest.raises(c.SinSesion):
        d.iniciar(TOKEN, CLAVE, CODIGO)
    limpio(p)


def test_el_proceso_muere_a_mitad_error_limpio():
    p = ProcFalso({3: ([J_SECRETO], None), 4: ([], 1)}, stderr="fallo interno")
    d, _ = dialogo(p)
    d.iniciar(TOKEN, CLAVE, CODIGO)
    with pytest.raises(c.ErrorNucleo) as e:
        d.confirmar("111111")
    assert SECRETO not in str(e.value)
    limpio(p)
    p = ProcFalso({}, al_cerrar=((), 1))  # muere antes de contestar a la fase (a)
    p.salir(1)
    d, _ = dialogo(p)
    with pytest.raises(c.ErrorNucleo):
        d.iniciar(TOKEN, CLAVE, CODIGO)  # escribir a un proceso muerto no cuelga ni lanza al exterior
    limpio(p)


def test_entradas_invalidas_no_lanzan_ningun_proceso():
    d, fab = dialogo(feliz())
    for args in ((TOKEN, "a\nb", CODIGO), (TOKEN, CLAVE, "1\n2"), ("corto", CLAVE, CODIGO), (None, CLAVE, CODIGO)):
        with pytest.raises(c.EntradaInvalida):
            d.iniciar(*args)
    assert fab.ordenes == []
    d.iniciar(TOKEN, CLAVE, CODIGO)
    for malo in ("12345", "1234567", "abcdef", "12 456", chr(0xFF11) * 6, None):
        with pytest.raises(c.EntradaInvalida):
            d.confirmar(malo)
    d.cerrar()
    assert hilos_totp() == []


def test_fabrica_que_falla_con_oserror_es_error_nucleo():
    k = c.ClienteNucleo(Nucleo(), fabrica_procesos=Fabrica(error=OSError("no sudo")), ajustes_totp=AJUSTES)
    with pytest.raises(c.ErrorNucleo):
        k.totp_reiniciar().iniciar(TOKEN, CLAVE, CODIGO)
    assert hilos_totp() == []


# ------------------------------------------------------------------ plazo total de 300 s


def test_plazo_total_300s_con_reloj_inyectado():
    reloj = Reloj(1000.0)
    p = ProcFalso({3: ([J_SECRETO], None), 4: ([j_inc(2)], None)})
    d, _ = dialogo(p, reloj=reloj)
    d.iniciar(TOKEN, CLAVE, CODIGO)
    assert d.restante() == 300.0
    reloj.t = 1299.5
    assert 0 < d.restante() < 1
    assert d.confirmar("111111").estado == "codigo_incorrecto"  # aun dentro del plazo
    reloj.t = 1300.0  # a los 300 s: se aborta, no se envia nada mas
    with pytest.raises(c.TiempoAgotado):
        d.confirmar("222222")
    assert d.restante() == 0 and p.recibidas == [TOKEN, CLAVE, CODIGO, "111111"]
    limpio(p)


def test_plazo_agotado_esperando_la_respuesta_aborta():
    p = ProcFalso({3: ([J_SECRETO], None)})  # no responde a los codigos
    d, _ = dialogo(p, reloj=Reloj(1000.0, paso=0.0))
    d.iniciar(TOKEN, CLAVE, CODIGO)
    d._reloj = reloj = Reloj(1000.0, paso=50.0)  # el tiempo pasa mientras se espera
    with pytest.raises(c.TiempoAgotado):
        d.confirmar("111111")
    assert reloj.t >= 1300.0
    limpio(p)


def test_plazo_agotado_en_la_fase_a_sin_respuesta():
    p = ProcFalso({})
    d, _ = dialogo(p, reloj=Reloj(1000.0, paso=100.0))
    with pytest.raises(c.TiempoAgotado):
        d.iniciar(TOKEN, CLAVE, CODIGO)
    limpio(p)


# ------------------------------------------------------------------ aborto y limpieza de procesos


def test_abortar_cierra_stdin_y_el_nucleo_no_cambia_nada():
    p = ProcFalso({3: ([J_SECRETO], None)})
    d, _ = dialogo(p)
    d.iniciar(TOKEN, CLAVE, CODIGO)
    r = d.abortar()
    assert r == ct.ResultadoAborto(True, 1) and p.terminado_por is None and p.recibidas == [TOKEN, CLAVE, CODIGO]
    limpio(p)
    assert d.abortar().sin_cambios is True and d.cerrar() is None  # idempotente


def test_proceso_colgado_se_termina_y_si_hace_falta_se_mata():
    p = ProcFalso({3: ([J_SECRETO], None)}, ignora_cierre=True)
    d, _ = dialogo(p)
    d.iniciar(TOKEN, CLAVE, CODIGO)
    r = d.abortar()
    assert p.terminado_por == "terminate" and r == ct.ResultadoAborto(False, -15)  # no confirmado: hay que comprobar
    limpio(p)
    p = ProcFalso({3: ([J_SECRETO], None)}, ignora_cierre=True, ignora_terminate=True)
    d, _ = dialogo(p)
    d.iniciar(TOKEN, CLAVE, CODIGO)
    assert d.abortar().sin_cambios is False and p.terminado_por == "kill"
    limpio(p)


def test_cerrar_en_segundo_plano_no_deja_hilos():
    p = ProcFalso({3: ([J_SECRETO], None)}, ignora_cierre=True)
    d, _ = dialogo(p)
    d.iniciar(TOKEN, CLAVE, CODIGO)
    h = d.cerrar_en_segundo_plano()
    assert p.stdin.cerrado  # stdin se cierra ya, sincronicamente
    h.join(5)
    assert not h.is_alive()
    limpio(p)


def test_cortar_mientras_otro_hilo_espera_la_respuesta():
    p = ProcFalso({3: ([J_SECRETO], None)})
    d, _ = dialogo(p)
    d.iniciar(TOKEN, CLAVE, CODIGO)
    fuera = []
    # el nucleo responde `abortado` al cerrar stdin; confirmar() ve EOF o el estado y termina sin colgarse
    h = threading.Thread(target=lambda: fuera.append(_intentar(d.confirmar, "111111")))
    h.start()
    time.sleep(0.05)
    d.cortar()
    h.join(5)
    assert not h.is_alive() and fuera[0][0] in ("resp", "err")
    d.cerrar()
    limpio(p)


def _intentar(fn, *a):
    try:
        return "resp", fn(*a)
    except c.ErrorCliente as e:
        return "err", e


# ------------------------------------------------------------------ estado de la sesion y cambiar contrasena


def test_actualizar_estado_una_llamada_sesion_json_y_actualizar_desde():
    nucleo, ctl, app, cuenta, _, reloj = montar()
    assert cuenta.texto_estado == "" and nucleo.ordenes == []  # nada al crear la pestana
    assert cuenta.actualizar_estado()
    assert nucleo.subs() == ["sesion"] and nucleo.ordenes[0] == [*BASE, "sesion", "--json", "--token-stdin"]
    assert nucleo.entradas == [TOKEN + "\n"]
    # el maximo es el real del nucleo; la inactividad vuelve al plazo completo porque la propia llamada la renueva
    assert ctl.estado.restante(reloj()) == (900, 7200)
    assert "admin1" in cuenta.texto_estado and "10:00" in cuenta.texto_estado and "2:00:00" in cuenta.texto_estado
    assert TOKEN not in cuenta.texto_estado and cuenta.botones_activos()


def test_actualizar_estado_con_datos_invalidos_o_sin_sesion():
    nucleo, ctl, app, cuenta, _, _ = montar()
    nucleo.respuestas["sesion"] = (0, js(usuario="a", restringida=False) + "\n", "")
    assert cuenta.actualizar_estado()
    assert cuenta.mensaje.startswith("ERROR") and ctl.estado.abierta
    nucleo.respuestas["sesion"] = (1, "", "no hay sesion: haz login")
    cuenta.actualizar_estado()
    assert not ctl.estado.abierta and not cuenta.activo  # login via controlador


def test_cambiar_clave_ok_descarta_el_token_y_vuelve_al_login_con_mensaje():
    nucleo, ctl, app, cuenta, _, _ = montar()
    resultados = []
    app_cc = app.cambiar_clave
    app.cambiar_clave = lambda a, n, r, al=None: app_cc(a, n, r, lambda t: (resultados.append(t), al(t))[1])
    assert cuenta.cambiar_clave(CLAVE, NUEVA, NUEVA)
    assert nucleo.entradas == [f"{TOKEN}\n{CLAVE}\n{NUEVA}\n{NUEVA}\n"]
    assert nucleo.ordenes == [[*BASE, "cambiar-clave", "--token-stdin"]]
    assert resultados[0].pantalla == ctl_mod.LOGIN and resultados[0].mensaje == "Contrasena cambiada. Entra de nuevo."
    assert not ctl.estado.abierta and not cuenta.activo


@pytest.mark.parametrize("respuesta,esperado", [
    ((1, js(estado="error", motivo="credenciales incorrectas") + "\n", "credenciales incorrectas"),
     "credenciales incorrectas"),
    ((1, js(estado="error", motivo="las contrasenas no coinciden") + "\n", ""), "no coinciden"),
    ((1, js(estado="error", motivo="la contrasena no cumple la politica: minimo 12 caracteres") + "\n", ""), "politica"),
    ((1, "", "cuenta bloqueada hasta 12:34 UTC"), "cuenta bloqueada hasta 12:34 UTC"),
])
def test_cambiar_clave_errores_se_muestran_sin_repetir_contrasenas(respuesta, esperado):
    nucleo, ctl, app, cuenta, _, _ = montar()
    nucleo.respuestas["cambiar-clave"] = respuesta
    assert cuenta.cambiar_clave(CLAVE, NUEVA, NUEVA)
    assert esperado in cuenta.mensaje_clave and CLAVE not in cuenta.mensaje_clave and NUEVA not in cuenta.mensaje_clave
    assert ctl.estado.abierta and cuenta.activo and cuenta.botones_activos()


def test_cambiar_clave_sin_sesion_lleva_al_login():
    nucleo, ctl, app, cuenta, _, _ = montar()
    nucleo.respuestas["cambiar-clave"] = (1, "", "no hay sesion: haz login")
    cuenta.cambiar_clave(CLAVE, NUEVA, NUEVA)
    assert not ctl.estado.abierta and ctl.pantalla == ctl_mod.LOGIN


# ------------------------------------------------------------------ dialogo TOTP: modelo


def test_flujo_completo_ok_descarta_el_token_y_vuelve_al_login():
    p = feliz()
    (nucleo, ctl, app, cuenta, fab, _), m = abrir_hasta_secreto(p)
    assert app.reservado and m.paso == 2 and m.secreto_visible() == SECRETO
    assert fab.ordenes == [ORDEN_TOTP] and p.recibidas == [TOKEN, CLAVE, CODIGO]
    assert nucleo.ordenes == []  # el reinicio no usa el ejecutor de una sola orden
    s = m._secreto
    assert m.confirmar("654321")
    assert not ctl.estado.abierta and ctl.pantalla == ctl_mod.LOGIN
    assert m.terminado and not m.activo and m.secreto_visible() == "" and m._secreto is None and s.valor == ""
    assert not app.reservado and cuenta.totp is None and not cuenta.activo
    limpio(p)


def test_mensaje_de_login_tras_el_reinicio_y_tras_error_posterior():
    for resp, texto in ((J_OK, ctl_mod.MSG_TOTP_REINICIADO), (js(estado="error", motivo="x"), ctl_mod.MSG_TOTP_ERROR_POSTERIOR)):
        p = ProcFalso({3: ([J_SECRETO], None), 4: ([resp], 0 if resp == J_OK else 1)})
        (_, ctl, app, cuenta, _, _), m = abrir_hasta_secreto(p)
        t = ctl.totp_paso(lambda cl, tk: m._nucleo.confirmar("111111"))
        assert t.pantalla == ctl_mod.LOGIN and t.mensaje == texto and not ctl.estado.abierta
        m.forzar_cierre()
    assert ctl_mod.MSG_TOTP_REINICIADO == "TOTP reiniciado. Entra de nuevo con el codigo nuevo."


def test_codigo_erroneo_reintenta_hasta_3_y_agotados_no_cambia_nada():
    p = ProcFalso({3: ([J_SECRETO], None), 4: ([j_inc(2)], None), 5: ([j_inc(1)], None),
                   6: ([j_inc(0), J_ABORTADO], 1)})
    (nucleo, ctl, app, cuenta, _, _), m = abrir_hasta_secreto(p)
    assert m.confirmar("000001") and "Intentos restantes: 2" in m.mensaje and m.paso == 2 and m.botones_activos()
    assert m.confirmar("000002") and "Intentos restantes: 1" in m.mensaje
    assert m.confirmar("000003")
    assert m.terminado and m.activo and ctl.estado.abierta and ctl.pantalla == ctl_mod.PRINCIPAL
    assert "No se ha cambiado nada" in m.final and "intentos" in m.final
    assert nucleo.ordenes == [] and not app.reservado and m.secreto_visible() == ""
    assert cuenta.mensaje == m.final and cuenta.totp is None
    limpio(p)


def test_cancelar_borra_el_secreto_avisa_y_mantiene_la_sesion():
    p = ProcFalso({3: ([J_SECRETO], None)})
    (nucleo, ctl, app, cuenta, _, _), m = abrir_hasta_secreto(p)
    s = m._secreto
    m.cancelar()
    assert s.valor == "" and m._secreto is None and m.secreto_visible() == ""
    assert m.terminado and "No se ha cambiado nada" in m.final and ctl.estado.abierta and not app.reservado
    assert nucleo.ordenes == []  # el codigo de salida confirmo que no cambio nada: ninguna llamada extra
    assert p.recibidas == [TOKEN, CLAVE, CODIGO]
    assert cuenta.mensaje == m.final and cuenta.botones_activos()
    limpio(p)


def test_cancelar_sin_confirmar_el_aborto_comprueba_la_sesion_una_vez():
    p = ProcFalso({3: ([J_SECRETO], None)}, ignora_cierre=True)  # se termina a la fuerza: no hay codigo de salida fiable
    (nucleo, ctl, app, cuenta, _, _), m = abrir_hasta_secreto(p)
    m.cancelar()
    assert nucleo.subs() == ["sesion"] and ctl.estado.abierta and m.terminado
    assert "no se haya cambiado nada" in m.final and "admin-reset" in m.final
    limpio(p)


def test_cancelar_sin_confirmar_con_sesion_cerrada_va_al_login():
    p = ProcFalso({3: ([J_SECRETO], None)}, ignora_cierre=True)
    (nucleo, ctl, app, cuenta, _, _), m = abrir_hasta_secreto(p)
    nucleo.respuestas["sesion"] = (1, "", "no hay sesion: haz login")
    m.cancelar()
    assert nucleo.subs() == ["sesion"] and not ctl.estado.abierta and ctl.pantalla == ctl_mod.LOGIN
    assert m.terminado and m.secreto_visible() == "" and not app.reservado
    limpio(p)


def test_cancelar_en_el_paso_1_no_lanza_nada():
    nucleo, ctl, app, cuenta, fab, _ = montar()
    m = cuenta.abrir_totp()
    assert m.paso == 1 and app.reservado
    assert not m.continuar("", CODIGO) and not m.continuar(CLAVE, "12345") and fab.ordenes == []
    m.cancelar()
    assert m.terminado and fab.ordenes == [] and nucleo.ordenes == [] and ctl.estado.abierta and not app.reservado


def test_vencer_con_reloj_inyectado_aborta_y_avisa():
    p = ProcFalso({3: ([J_SECRETO], None)})
    (nucleo, ctl, app, cuenta, _, reloj), m = abrir_hasta_secreto(p)
    reloj.t += 299.0
    assert m.restante() == 1 and not m.vencer() and not m.terminado
    reloj.t += 1.0
    assert m.restante() == 0 and m.vencer()
    assert m.terminado and "plazo" in m.final and "No se ha cambiado nada" in m.final and ctl.estado.abierta
    assert m.secreto_visible() == ""
    limpio(p)


@pytest.mark.parametrize("script", [
    {3: ([J_SECRETO], None), 4: (["basura"], None)},          # no es JSON
    {3: ([J_SECRETO], None), 4: ([js(estado="rara")], None)},  # estado desconocido
    {3: ([J_SECRETO], None), 4: ([], 1)},                       # el proceso muere a mitad
])
def test_error_en_la_confirmacion_aborta_siempre(script):
    p = ProcFalso(script)
    (nucleo, ctl, app, cuenta, _, _), m = abrir_hasta_secreto(p)
    assert m.confirmar("111111")
    assert m.terminado and ("No se ha cambiado nada" in m.final or "no se haya cambiado nada" in m.final)
    assert m.secreto_visible() == "" and ctl.estado.abierta and not app.reservado
    limpio(p)


def test_errores_de_la_fase_a_dejan_el_paso_1_y_sinsesion_lleva_al_login():
    p = ProcFalso({3: ([], 1)}, stderr="credenciales incorrectas")
    nucleo, ctl, app, cuenta, fab, _ = montar(p)
    m = cuenta.abrir_totp()
    assert m.continuar(CLAVE, CODIGO)
    assert m.paso == 1 and "credenciales incorrectas" in m.mensaje and CLAVE not in m.mensaje and not m.terminado
    assert app.reservado and m.secreto_visible() == ""
    p2 = ProcFalso({1: ([], 1)}, stderr="no hay sesion: haz login")
    fab.procs.append(p2)
    assert m.continuar(CLAVE, CODIGO)
    assert not ctl.estado.abierta and m.terminado and not m.activo and not app.reservado
    limpio(p), limpio(p2)


def test_la_gui_no_expone_el_secreto_mas_alla_del_paso_2():
    p = feliz()
    nucleo, ctl, app, cuenta, _, _ = montar(p)
    m = cuenta.abrir_totp()
    assert m.secreto_visible() == ""  # paso 1
    m.continuar(CLAVE, CODIGO)
    assert m.secreto_visible() == SECRETO  # paso 2
    for objeto in (m, cuenta, m._secreto, ctl, app.controlador.estado):
        assert SECRETO not in repr(objeto) and SECRETO not in str(objeto)
    m.cancelar()
    assert m.secreto_visible() == "" and SECRETO not in repr(vars(m)) and SECRETO not in cuenta.mensaje + m.final
    limpio(p)


# ------------------------------------------------------------------ exclusion: una llamada a la vez


def test_con_el_dialogo_abierto_no_se_lanza_ninguna_otra_llamada():
    p = ProcFalso({3: ([J_SECRETO], None)})
    (nucleo, ctl, app, cuenta, _, _), m = abrir_hasta_secreto(p)
    antes = list(nucleo.ordenes)
    assert not cuenta.botones_activos() and not cuenta.actualizar_estado() and not cuenta.cambiar_clave("a", "b", "c")
    assert cuenta.abrir_totp() is None
    assert not app.ejecutar_accion(lambda cl, tk: cl.sesion(tk)) and not app.cambiar_clave("a", "b", "c")
    assert not app.reservar() and nucleo.ordenes == antes
    m.cancelar()
    assert app.ejecutar_accion(lambda cl, tk: cl.sesion(tk)) and nucleo.subs()[-1] == "sesion"
    limpio(p)


def test_no_se_abre_el_dialogo_con_otra_llamada_en_curso():
    nucleo, ctl, app, cuenta, fab, _ = montar(diferido=True)
    assert cuenta.actualizar_estado() and not cuenta.botones_activos()
    assert cuenta.abrir_totp() is None and fab.ordenes == []
    app.correr()
    assert cuenta.abrir_totp() is not None


def test_cancelar_con_un_paso_en_curso_corta_stdin_y_aborta_al_terminar():
    p = ProcFalso({3: ([J_SECRETO], None)})
    nucleo, ctl, app, cuenta, fab, _ = montar(p, diferido=True)
    m = cuenta.abrir_totp()
    m.continuar(CLAVE, CODIGO)
    app.correr()  # iniciar
    assert m.paso == 2
    m.confirmar("111111")  # el paso queda en curso (hilo de trabajo ocupado)
    assert app.ocupado and not p.stdin.cerrado
    m.cancelar()
    assert p.stdin.cerrado and m.secreto_visible() == "" and not m.terminado  # stdin ya cerrado, secreto ya borrado
    app.correr()  # termina el paso en curso (el nucleo ya no escucha) y se lanza el aborto
    assert app.pendiente is not None
    app.correr()
    assert m.terminado and "No se ha cambiado nada" in m.final and ctl.estado.abierta and not app.reservado
    limpio(p)


def test_cancelar_mientras_se_espera_el_secreto():
    p = ProcFalso({3: ([J_SECRETO], None)})
    nucleo, ctl, app, cuenta, fab, _ = montar(p, diferido=True)
    m = cuenta.abrir_totp()
    m.continuar(CLAVE, CODIGO)
    m.cancelar()
    assert m._abortando and not m.terminado
    app.correr()  # iniciar termina y trae el secreto: se borra y se aborta
    assert app.pendiente is not None and m.secreto_visible() == ""
    app.correr()
    assert m.terminado and ctl.estado.abierta and m._secreto is None
    limpio(p)


def test_cambio_de_pantalla_con_el_dialogo_abierto_borra_todo():
    p = ProcFalso({3: ([J_SECRETO], None)})
    (nucleo, ctl, app, cuenta, _, _), m = abrir_hasta_secreto(p)
    s = m._secreto
    cuenta.cerrar()  # la vista desaparece (tick, cierre de ventana...)
    assert s.valor == "" and m.terminado and not m.activo and not app.reservado and cuenta.totp is None
    limpio(p)


def test_aplicacion_real_rechaza_lo_no_reservado_mientras_dure_la_reserva():
    class Vista:
        def __init__(self):
            self.ocupado_ = []

        def ocupado(self, v):
            self.ocupado_.append(v)

    class Trab:
        def __init__(self):
            self.enviados = []

        def enviar(self, tarea, cb):
            self.enviados.append((tarea, cb))

    class Var:
        def set(self, v):
            pass

    a = app_mod.Aplicacion.__new__(app_mod.Aplicacion)
    a._vista, a._trabajador, a._estado_var = Vista(), Trab(), Var()
    a._ocupado = a._cerrando = a._reservado = False
    a.controlador = type("C", (), {"totp_paso": lambda s, p: None})()
    assert a.reservar() and not a.reservar()
    assert a._lanzar(lambda: None) is False and a.ejecutar_accion(lambda cl, tk: None) is False
    assert a.cambiar_clave("a", "b", "c") is False and a._trabajador.enviados == []
    assert a.totp_paso(lambda cl, tk: None) is True and len(a._trabajador.enviados) == 1
    assert a.totp_paso(lambda cl, tk: None) is False  # una a la vez tambien dentro del dialogo
    a._ocupado = False
    a.liberar()
    assert a._reservado is False and a.totp_paso(lambda cl, tk: None) is False  # sin reserva no vale
    assert a._lanzar(lambda: None) is True and a._vista.ocupado_[0] is True


# ------------------------------------------------------------------ vistas con un Tk falso (sin ventanas)


class W:
    def __init__(self, fab, clase, padre=None, **kw):
        self.fab, self.clase, self.padre, self.kw = fab, clase, padre, dict(kw)
        self.destruido, self.bindings = False, {}
        fab.todos.append(self)

    def configure(self, **kw):
        self.kw.update(kw)

    def cget(self, k):
        return self.kw.get(k)

    def bind(self, evento, fn=None, add=None):
        self.bindings[evento] = fn

    def destroy(self):
        self.destruido = True

    def winfo_exists(self):
        return not self.destruido

    def winfo_toplevel(self):
        return self

    def register(self, fn):
        return "cmd"

    def after(self, ms, fn=None):
        return "after"

    def __getattr__(self, nombre):  # pack, grid, title, grab_set, focus_set...: no hacen nada
        return lambda *a, **k: None


class Var:
    def __init__(self, value=""):
        self.v = value

    def get(self):
        return self.v

    def set(self, v):
        self.v = v


class FakeTk:
    def __init__(self):
        self.todos = []
        fab = self

        class Mod:
            pass

        self.tk, self.ttk = Mod(), Mod()
        self.tk.Toplevel = lambda padre=None, **kw: W(fab, "Toplevel", padre, **kw)
        self.tk.StringVar = Var
        for nombre in ("Frame", "Label", "Button", "Entry", "LabelFrame", "Notebook"):
            setattr(self.ttk, nombre, (lambda n: lambda padre=None, **kw: W(fab, n, padre, **kw))(nombre))

    def de(self, clase):
        return [w for w in self.todos if w.clase == clase]

    def textos(self):
        return [str(w.kw.get("text", "")) for w in self.todos]


def vista_falsa(*procs):
    nucleo, ctl, app, _, fab, reloj = montar(*procs)
    from bastionlx.gui.vistas.cuenta import VistaCuenta
    tk = FakeTk()
    acciones = []
    v = VistaCuenta(tk.tk, tk.ttk, W(tk, "Frame"), app, lambda: acciones.append("cerrar"),
                    lambda: acciones.append("todas"))
    app.vista_cerrar = v.cerrar
    return tk, v, app, ctl, nucleo, acciones


def test_vista_pestana_cuenta_sin_llamadas_y_con_los_botones_pedidos():
    tk, v, app, ctl, nucleo, acciones = vista_falsa()
    botones = [str(w.kw["text"]) for w in tk.de("Button")]
    assert botones == ["Actualizar estado", "Cambiar contrasena...", "Reiniciar TOTP...", "Cerrar sesion",
                       "Cerrar todas mis sesiones"]
    assert nucleo.ordenes == []
    assert any("local y solo orientativa" in t for t in tk.textos())
    tk.de("Button")[3].kw["command"](), tk.de("Button")[4].kw["command"]()
    assert acciones == ["cerrar", "todas"]  # las mismas funciones de la barra superior


def test_vista_dialogo_totp_secreto_en_label_sin_copiar_y_se_borra_al_cerrar():
    p = ProcFalso({3: ([J_SECRETO], None)})
    tk, v, app, ctl, nucleo, _ = vista_falsa(p)
    v._abrir_totp()
    d = v._dlg_totp
    assert d is not None and app.reservado and not any(SECRETO in t for t in tk.textos())
    d._clave.set(CLAVE)
    d._codigo.set(CODIGO)
    d._continuar()
    assert d._clave.get() == "" and d._codigo.get() == ""  # campos vaciados
    labels = [w for w in tk.de("Label") if w.kw.get("text") == SECRETO]
    assert len(labels) == 1 and labels[0] is d._lbl_secreto  # el secreto vive en un Label
    todos = [w for w in tk.todos if SECRETO in str(w.kw.get("text", "")) or SECRETO in repr(w.kw)]
    assert todos == labels
    assert not any(isinstance(x.v, str) and SECRETO in x.v for x in [d._clave, d._codigo, d._codigo2])
    assert not any("copiar" in t.lower() or "qr" in t.lower().split() for t in tk.textos())
    dialogo_w = d.ventana
    assert [str(w.kw.get("text")) for w in tk.todos if w.clase == "Button" and w.padre is not None and
            w.kw.get("command") in (d.cancelar,)] == ["Cancelar", "Cancelar"]
    assert dialogo_w.bindings["<Escape>"] is not None  # Escape cancela
    # Cancelar es el boton por defecto
    assert d.b_cancelar2.kw["default"] == "active" and d.b_cancelar.kw["default"] == "active"
    assert any("Se muestra una sola vez" in t for t in tk.textos())
    lbl = d._lbl_secreto
    d.cancelar()  # sincrono con los dobles: el modelo termina y el dialogo se destruye
    assert lbl.kw["text"] == "" and d.cerrado and dialogo_w.destruido and v._dlg_totp is None
    assert not any(SECRETO in str(w.kw) for w in tk.todos)
    assert "No se ha cambiado nada" in v._linea.get() and not app.reservado
    limpio(p)


def test_vista_confirmar_vacia_el_campo_tras_un_codigo_erroneo():
    p = ProcFalso({3: ([J_SECRETO], None), 4: ([j_inc(2)], None)})
    tk, v, app, ctl, nucleo, _ = vista_falsa(p)
    v._abrir_totp()
    d = v._dlg_totp
    d._clave.set(CLAVE), d._codigo.set(CODIGO), d._continuar()
    d._codigo2.set("000001")
    d._confirmar()
    assert d._codigo2.get() == "" and "Intentos restantes: 2" in d._texto.kw["text"] and not d.cerrado
    d.forzar()
    v.modelo.cerrar()
    limpio(p)


def test_vista_cerrar_destruye_dialogos_y_aborta():
    p = ProcFalso({3: ([J_SECRETO], None)})
    tk, v, app, ctl, nucleo, _ = vista_falsa(p)
    v._abrir_totp()
    d = v._dlg_totp
    d._clave.set(CLAVE), d._codigo.set(CODIGO), d._continuar()
    s = v.modelo.totp._secreto
    v.cerrar()
    assert d.cerrado and s.valor == "" and not app.reservado
    limpio(p)


def test_vista_cambiar_clave_dialogo_politica_campos_ocultos_y_vaciados():
    tk, v, app, ctl, nucleo, _ = vista_falsa()
    nucleo.respuestas["cambiar-clave"] = (1, js(estado="error", motivo="credenciales incorrectas") + "\n", "")
    v._abrir_clave()
    d = v._dlg_clave
    assert any("12 a 128 caracteres" in t and "2 especiales" in t for t in tk.textos())
    entradas = [w for w in tk.de("Entry") if w.padre is not None]
    assert len(entradas) == 3 and all(w.kw.get("show") == "*" for w in entradas)
    for var, valor in zip(d._vars, (CLAVE, NUEVA, NUEVA)):
        var.set(valor)
    d._enviar()
    assert [x.get() for x in d._vars] == ["", "", ""]
    assert d._texto.kw["text"] == "credenciales incorrectas" and CLAVE not in d._texto.kw["text"]
    d._vars[0].set(CLAVE)
    d._vars[1].set(NUEVA), d._vars[2].set(NUEVA)
    nucleo.respuestas["cambiar-clave"] = (0, J_OK + "\n", "")
    d._enviar()
    assert not ctl.estado.abierta and ctl.pantalla == ctl_mod.LOGIN and [x.get() for x in d._vars] == ["", "", ""]


def test_ventana_principal_engancha_la_pestana_cuenta(monkeypatch):
    from bastionlx.gui.vistas import principal

    class Otra:  # las otras pestanas no se tocan: aqui se sustituyen por un doble inerte
        def __init__(self, tk, ttk, padre, ejecutar_accion):
            pass

        def ocupado(self, valor):
            pass

        def abrir(self):
            pass

    for nombre in ("VistaSolicitudes", "VistaHistorico", "VistaSistema"):
        monkeypatch.setattr(principal, nombre, Otra)
    tk = FakeTk()
    nucleo, ctl, app, _, _, _ = montar()
    args = (tk.tk, tk.ttk, W(tk, "Frame"), "admin1", lambda: None, lambda: None, lambda *a, **k: True)
    sin = principal.VistaPrincipal(*args)
    assert sin.cuenta is None and "Cuenta no disponible" in tk.textos()
    con = principal.VistaPrincipal(*args, anfitrion=app)
    assert con.cuenta is not None and "Pendiente (bloque 5.6)" not in tk.textos() and "Cuenta" in con.pestanas
    con.ocupado(True)
    assert con.cuenta.modelo.externo is True and not con.cuenta.modelo.botones_activos()
    con.cerrar()
    assert con.cuenta.modelo.activo is False and nucleo.ordenes == []


# ------------------------------------------------------------------ importacion y humo con Tk real


def test_importar_los_modulos_nuevos_no_carga_tkinter_ni_usa_shell():
    codigo = ("import sys; import bastionlx.gui.cliente_totp, bastionlx.gui.cuenta, bastionlx.gui.vistas.cuenta, "
              "bastionlx.gui.vistas.principal; "
              "sys.exit(1 if any(m == 'tkinter' or m.startswith('tkinter.') for m in sys.modules) else 0)")
    r = subprocess.run([sys.executable, "-c", codigo], env={"PYTHONPATH": str(RAIZ / "src"),
                                                            "PATH": os.environ["PATH"]},
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    fuente = (RAIZ / "src/bastionlx/gui/cliente_totp.py").read_text(encoding="ascii")
    assert "shell=False" in fuente and "shell=True" not in fuente and "os.system" not in fuente
    for modulo in ("cuenta.py", "vistas/cuenta.py", "cliente_totp.py"):
        texto = (RAIZ / "src/bastionlx/gui" / modulo).read_text(encoding="ascii")
        assert not re.search(r"\bprint\(|logging|clipboard|clipboard_append|selection_get", texto), modulo


_HAY_TK = importlib.util.find_spec("tkinter") is not None
_HAY_PANTALLA = bool(os.environ.get("DISPLAY"))


@pytest.mark.skipif(not (_HAY_TK and _HAY_PANTALLA), reason="requiere tkinter y una pantalla (DISPLAY)")
def test_humo_vista_cuenta_con_tk_real():
    import tkinter as tk
    from tkinter import ttk
    from bastionlx.gui.vistas.cuenta import VistaCuenta
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no se pudo abrir la pantalla")
    try:
        root.withdraw()
        p = ProcFalso({3: ([J_SECRETO], None)})
        nucleo, ctl, app, _, _, _ = montar(p)
        marco = ttk.Frame(root)
        marco.pack()
        v = VistaCuenta(tk, ttk, marco, app, lambda: None, lambda: None)
        app.vista_cerrar = v.cerrar
        root.update()
        assert nucleo.ordenes == []
        v._abrir_totp()
        d = v._dlg_totp
        d._clave.set(CLAVE), d._codigo.set(CODIGO), d._continuar()
        root.update()
        assert d._lbl_secreto.winfo_class() == "TLabel" and d._lbl_secreto.cget("text") == SECRETO
        d.cancelar()
        root.update()
        assert v._dlg_totp is None and not app.reservado
    finally:
        root.destroy()


# ------------------------------------------------------------------ despliegue


def test_instalador_instala_y_comprueba_los_dos_lanzadores():
    texto = (DESP / "02-instalar.sh").read_text(encoding="ascii")
    codigo = "\n".join(l for l in texto.splitlines() if l.strip() and not l.lstrip().startswith("#"))
    assert 'LANZADORES="bastionlx bastionlx-gui"' in codigo and "scripts/bastionlx-gui" in codigo
    assert codigo.count("for LANZADOR in $LANZADORES") == 2
    assert '#!$DESTINO/bin/python3 -I' in codigo and 'sed -i "1s|.*|$SHEBANG|" "$DESTINO/bin/$LANZADOR"' in codigo
    assert codigo.index('pip" install') < codigo.index("1s|") < codigo.index("PRIMERA=$(head -1")
    assert '[ -x "$DESTINO/bin/$LANZADOR" ]' in codigo
    assert not re.search(r"(?m)^\s*\"?\$DESTINO/bin/bastionlx-gui\"?\s", codigo)  # el instalador no ejecuta la GUI


def test_scripts_y_pyproject_de_la_gui_llevan_dash_i():
    assert (RAIZ / "scripts/bastionlx-gui").read_text(encoding="ascii").splitlines()[0] == "#!python -I"
    assert (RAIZ / "scripts/bastionlx").read_text(encoding="ascii").splitlines()[0] == "#!python -I"
    assert '"scripts/bastionlx-gui"' in (RAIZ / "pyproject.toml").read_text(encoding="ascii")


def test_mensaje_final_dice_que_init_baseline_necesita_sesion():
    texto = (DESP / "02-instalar.sh").read_text(encoding="ascii")
    final = texto[texto.index("Instalacion terminada"):]
    assert "init-baseline ya NO se puede lanzar ahora mismo" in final and "exige sesion" in final
    assert "dar de alta al admin" in final and "pestana Sistema" in final
    assert "Siguiente: sudo /opt/bastionlx/bin/bastionlx-env init-baseline" not in texto


def test_ningun_fichero_de_despliegue_concede_mas_que_el_envoltorio():
    regla = "%bastionlx ALL=(root) NOPASSWD: /opt/bastionlx/bin/bastionlx-env"
    efectivas = [l.strip() for l in (DESP / "sudoers-bastionlx.example").read_text(encoding="ascii").splitlines()
                 if l.strip() and not l.lstrip().startswith("#")]
    assert efectivas == [regla]
    for ruta in sorted(DESP.iterdir()):
        if not ruta.is_file():
            continue
        texto = ruta.read_text(encoding="ascii")
        for m in re.finditer(r"NOPASSWD:\s*(\S+)", texto):
            assert m.group(1).rstrip(".,`;)") == "/opt/bastionlx/bin/bastionlx-env", (ruta.name, m.group(0))
        assert not re.search(r"ALL=\(ALL", texto), ruta.name
        reglas = [l for l in texto.splitlines() if re.match(r"\s*[%\w]+\s+ALL=\(", l) and "NOPASSWD" in l]
        assert all("SETENV" not in l and "env_keep" not in l for l in reglas), ruta.name
    for nombre in ("sudoers-bastionlx.example", "03-instalar-sudoers.sh"):
        assert "bastionlx-gui" not in (DESP / nombre).read_text(encoding="ascii"), nombre


def test_documentacion_de_la_cuenta_y_del_plazo_total():
    docs = RAIZ / "docs"
    fj = (docs / "formato-json.md").read_text(encoding="ascii")
    assert "plazo TOTAL de 300 segundos para" in fj and "desde la linea anterior" not in fj
    gui = (docs / "gui.md").read_text(encoding="ascii")
    for clave in ("Pestana Cuenta (bloque 5.6)", "Cliente interactivo de totp-reiniciar", "Dialogo TOTP", "reservar()"):
        assert clave in gui, clave
    e2e = (DESP / "PRUEBA-E2E.md").read_text(encoding="ascii")
    assert "## 13. Fase 5: aplicacion grafica" in e2e and all(f"**G-{n}." in e2e and f"| G-{n} |" in e2e
                                                              for n in range(1, 13))
    assert "read -s " not in e2e and "read -s\n" not in e2e
    readme = (RAIZ / "README.md").read_text(encoding="ascii")
    assert "## Aplicacion grafica (Fase 5)" in readme and "python3-tk" in readme and "Nunca como root" in readme
