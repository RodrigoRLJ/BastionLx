"""Cliente interactivo de `totp-reiniciar --token-stdin` (Fase 5, bloque 5.6) SIN Tkinter.

Es el unico comando que no cabe en subprocess.run: el secreto nuevo sale ANTES de pedir los codigos de confirmacion.
Por eso se usa Popen con la misma orden que el resto ([sudo, -n, --, envoltorio, totp-reiniciar, --token-stdin]),
el mismo entorno minimo y cwd fijo, y tuberias en stdin, stdout y stderr. La fabrica de procesos y el reloj son
inyectables. Los errores son los tipados de cliente.py. Contrasena, codigo, token y secreto jamas van en argumentos,
entorno, ficheros, logs, repr ni excepciones.
"""

import json
import queue
import re
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from bastionlx.gui.cliente import (DIRECTORIO, ENTORNO, ENVOLTORIO, SUDO, EntradaInvalida, ErrorNucleo, SalidaInvalida,
                                   TiempoAgotado, _clasificar, _linea_valida, _token_valido, sanear)

PLAZO_TOTP = 300.0  # TOTAL para todo el dialogo (= auth_cmd.PLAZO_CONFIRMACION_TOKEN; aqui cuenta desde el inicio)
INTENTOS_TOTP = 3  # = auth_cmd.INTENTOS_CONFIRMACION
ESPERA_SALIDA = 3.0  # tras cerrar stdin, el nucleo sale solo (responde "abortado"): se le da este margen
ESPERA_TERMINAR = 2.0  # tras terminate() y tras kill()
ESPERA_HILOS = 1.0
MAX_LINEA_TOTP = 4096
PASO_ESPERA = 0.25  # cada espera de la cola dura como mucho esto: el plazo se comprueba con el reloj inyectable

_RE_SECRETO = re.compile(r"[A-Z2-7]{4}(?: [A-Z2-7]{4}){7}")  # 32 caracteres base32 en 8 grupos de 4
_RE_CODIGO_TOTP = re.compile(r"[0-9]{6}")
MSG_PLAZO_TOTP = "Se agoto el plazo de 5 minutos: no se ha cambiado nada"
MSG_TOTP_CERRADO = "El dialogo de reinicio de TOTP ya esta cerrado"


def proceso_real(orden: list[str]):
    """Popen por defecto: sin shell, entorno minimo, cwd fijo, tuberias de texto. Los tests inyectan otra fabrica."""
    return subprocess.Popen(orden, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, encoding="utf-8", errors="replace", bufsize=1, cwd=DIRECTORIO,
                            env=dict(ENTORNO), shell=False, close_fds=True)


class Secreto:
    """Secreto TOTP nuevo (en grupos de 4). Su repr y str no lo muestran; borrar() lo sobrescribe."""
    __slots__ = ("_valor",)

    def __init__(self, valor: str):
        self._valor = valor

    def __repr__(self) -> str:
        return "Secreto(***)"

    __str__ = __repr__

    def __bool__(self) -> bool:
        return bool(self._valor)

    def __reduce__(self):
        raise TypeError("un secreto no se serializa")

    @property
    def valor(self) -> str:
        return self._valor

    def borrar(self) -> None:
        self._valor = ""


@dataclass(frozen=True)
class RespuestaTotp:
    """estado: ok | codigo_incorrecto | abortado | error (ver docs/formato-json.md)."""
    estado: str
    intentos_restantes: int = 0
    motivo: str = ""


@dataclass(frozen=True)
class ResultadoAborto:
    """sin_cambios: el nucleo salio con codigo distinto de 0 tras responder `abortado` (no cambio nada). Si es
    False no se pudo confirmar y hay que comprobar la sesion."""
    sin_cambios: bool
    codigo_salida: int | None = None


class DialogoTotp:
    """Un reinicio de TOTP: un proceso `sudo -n -- ENVOLTORIO totp-reiniciar --token-stdin` con stdin, stdout y
    stderr en tuberias. iniciar(token, clave, codigo) envia las 3 lineas y devuelve el secreto (UNA linea JSON);
    confirmar(codigo) envia hasta 3 codigos; abortar() y cerrar() terminan sin confirmar.

    - Plazo TOTAL de PLAZO_TOTP segundos desde iniciar() (reloj inyectable). Un hilo lee stdout hacia una cola y
      la espera avanza en pasos cortos: nunca se bloquea sin limite. Otro hilo vacia stderr (acotado).
    - cerrar() es idempotente y no lanza: cierra stdin (el nucleo aborta sin cambiar nada), espera ESPERA_SALIDA,
      si sigue vivo terminate(), despues kill(), y une los hilos. No deja procesos ni hilos.
    - cortar() solo cierra stdin (rapido, apto para el hilo de Tk mientras otro hilo espera una respuesta).
    - El secreto no se guarda aqui: se entrega al llamador dentro de un Secreto. Ni repr ni excepciones lo llevan."""

    def __init__(self, fabrica: Callable[[list[str]], object] = proceso_real,
                 reloj: Callable[[], float] = time.monotonic, plazo: float = PLAZO_TOTP,
                 paso_espera: float = PASO_ESPERA, espera_salida: float = ESPERA_SALIDA,
                 espera_terminar: float = ESPERA_TERMINAR):
        self._orden = [SUDO, "-n", "--", ENVOLTORIO, "totp-reiniciar", "--token-stdin"]
        self._fabrica, self._reloj, self._plazo = fabrica, reloj, float(plazo)
        self._paso, self._espera_salida, self._espera_terminar = paso_espera, espera_salida, espera_terminar
        self._e = threading.Lock()  # stdin: escritura y cierre (secciones muy cortas)
        self._c = threading.Lock()  # limpieza (puede esperar unos segundos)
        self._proc = None
        self._hilos: list[threading.Thread] = []
        self._cola: queue.Queue = queue.Queue()
        self._stderr: list[str] = []
        self._limite: float | None = None
        self._intentos = 0
        self._cortado = False
        self._cerrado = False
        self._eof = False
        self._iniciado = False
        self._ultimo_estado = ""
        self.codigo_salida: int | None = None

    def __repr__(self) -> str:
        return "DialogoTotp()"

    __str__ = __repr__

    @property
    def intentos_usados(self) -> int:
        return self._intentos

    def restante(self) -> float:
        """Segundos que quedan del plazo total (0 si no ha empezado o ya vencio)."""
        return 0.0 if self._limite is None else max(0.0, self._limite - self._reloj())

    # ------------------------------------------------------------------ (a) token, contrasena y codigo

    def iniciar(self, token: str, clave: str, codigo: str) -> Secreto:
        lineas = [_token_valido(token), _linea_valida(clave), _linea_valida(codigo)]  # antes de lanzar nada
        if self._iniciado:
            raise ErrorNucleo(MSG_TOTP_CERRADO)
        self._iniciado = True
        secretos = [token, clave, codigo]
        self._limite = self._reloj() + self._plazo
        try:
            try:
                self._proc = self._fabrica(list(self._orden))
            except OSError:
                raise ErrorNucleo("No se pudo ejecutar sudo") from None
            self._arrancar_hilos()
            for linea in lineas:  # si el proceso ya murio se vera al leer: aqui solo se deja de escribir
                try:
                    self._escribir(linea + "\n")
                except ErrorNucleo:
                    break
            del lineas
            dato = self._json_o_none(self._siguiente())
            if isinstance(dato, dict) and dato.get("estado") == "secreto":
                grupos = dato.get("secreto_agrupado")
                if not isinstance(grupos, str) or not _RE_SECRETO.fullmatch(grupos):
                    raise SalidaInvalida("El nucleo devolvio un secreto con un formato no valido")
                return Secreto(grupos)
            self._rechazo_inicial(dato, secretos)
        except BaseException:
            self.cerrar()
            raise

    def _rechazo_inicial(self, dato, secretos) -> None:
        """Sin secreto: rechazo del nucleo (stdout con estado error y/o stderr), fallo de sudo o salida invalida."""
        motivo = ""
        if dato is not None:
            if not (isinstance(dato, dict) and dato.get("estado") == "error" and isinstance(dato.get("motivo"), str)):
                raise SalidaInvalida("El nucleo devolvio una respuesta no valida")
            motivo = dato["motivo"]
        self.cerrar()
        texto = f"{''.join(self._stderr)} {motivo}".strip()
        codigo = self.codigo_salida if isinstance(self.codigo_salida, int) and self.codigo_salida != 0 else 1
        e = _clasificar(codigo, texto, secretos)
        if type(e) is ErrorNucleo and not texto:
            e = ErrorNucleo("El nucleo termino sin devolver el secreto")
        raise e

    # ------------------------------------------------------------------ (c) codigos de confirmacion

    def confirmar(self, codigo: str) -> RespuestaTotp:
        if not isinstance(codigo, str) or not _RE_CODIGO_TOTP.fullmatch(codigo):
            raise EntradaInvalida("el codigo debe tener 6 digitos")
        if not self._iniciado or self._cerrado or self._cortado:
            raise ErrorNucleo(MSG_TOTP_CERRADO)
        if self._intentos >= INTENTOS_TOTP:
            raise ErrorNucleo("Ya se usaron los 3 intentos")
        try:
            if self.restante() <= 0:
                raise TiempoAgotado(MSG_PLAZO_TOTP)
            self._escribir(codigo + "\n")
            self._intentos += 1
            return self._respuesta(self._siguiente())
        except BaseException:
            self.cerrar()
            raise

    def _respuesta(self, linea) -> RespuestaTotp:
        if linea is None:  # el proceso murio a mitad
            self.cerrar()
            e = _clasificar(self.codigo_salida if isinstance(self.codigo_salida, int) else 1, "".join(self._stderr))
            raise ErrorNucleo(str(e) if type(e) is ErrorNucleo else "El nucleo termino sin responder")
        dato = self._json_o_none(linea)
        estado = dato.get("estado") if isinstance(dato, dict) else None
        if estado == "codigo_incorrecto":
            r = dato.get("intentos_restantes")
            if type(r) is not int or r != INTENTOS_TOTP - self._intentos:
                raise SalidaInvalida("El nucleo devolvio un numero de intentos no valido")
            self._ultimo_estado = estado
            if r > 0:
                return RespuestaTotp(estado, r)
            dato = self._json_o_none(self._siguiente())  # tras el tercer fallo siempre llega `abortado`
            if not isinstance(dato, dict) or dato.get("estado") != "abortado":
                raise SalidaInvalida("El nucleo devolvio una respuesta no valida")
            estado = "abortado"
        if estado not in ("ok", "abortado", "error"):
            raise SalidaInvalida("El nucleo devolvio una respuesta no valida")
        motivo = dato.get("motivo", "")
        motivo = sanear(motivo) if isinstance(motivo, str) else ""
        self._ultimo_estado = estado
        self.cerrar()
        if estado == "ok" and self.codigo_salida != 0:
            raise SalidaInvalida("El nucleo devolvio una respuesta contradictoria")
        return RespuestaTotp(estado, 0, motivo)

    # ------------------------------------------------------------------ abortar y limpiar

    def abortar(self) -> ResultadoAborto:
        """Cierra sin confirmar y comprueba por el codigo de salida y la ultima respuesta si no cambio nada."""
        self.cerrar()
        while True:  # lo que el nucleo escribio antes de salir (los hilos ya estan unidos)
            try:
                linea = self._cola.get_nowait()
            except queue.Empty:
                break
            try:
                dato = json.loads(linea) if isinstance(linea, str) else None
            except ValueError:
                dato = None
            if isinstance(dato, dict) and isinstance(dato.get("estado"), str):
                self._ultimo_estado = dato["estado"]
        c = self.codigo_salida
        return ResultadoAborto(isinstance(c, int) and c > 0 and self._ultimo_estado == "abortado", c)

    def cortar(self) -> None:
        """Cierra stdin ya (el nucleo aborta sin cambiar nada). Barato: se puede llamar desde el hilo de Tk."""
        with self._e:
            self._cortado = True
            if self._proc is not None:
                try:
                    self._proc.stdin.close()
                except Exception:
                    pass

    def cerrar(self) -> None:
        """Limpieza completa e idempotente. Nunca lanza."""
        self.cortar()
        with self._c:
            if self._cerrado:
                return
            self._cerrado = True
            proc = self._proc
            if proc is None:
                return
            self.codigo_salida = self._esperar(proc)
            for h in self._hilos:
                h.join(ESPERA_HILOS)
            for flujo in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
                try:
                    flujo.close()
                except Exception:
                    pass

    def cerrar_en_segundo_plano(self) -> threading.Thread:
        """Para el hilo de Tk: corta stdin ya y deja la espera y la terminacion en un hilo acotado."""
        self.cortar()
        h = threading.Thread(target=self.cerrar, name="bastionlx-gui-totp-cierre", daemon=True)
        h.start()
        return h

    def _esperar(self, proc):
        try:
            return proc.wait(timeout=self._espera_salida)
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            return None
        for accion in (proc.terminate, proc.kill):
            try:
                accion()
            except Exception:
                pass
            try:
                return proc.wait(timeout=self._espera_terminar)
            except subprocess.TimeoutExpired:
                continue
            except Exception:
                return None
        return None

    # ------------------------------------------------------------------ tuberias

    def _arrancar_hilos(self) -> None:
        def leer_salida(flujo):
            try:
                while True:
                    linea = flujo.readline(MAX_LINEA_TOTP + 1)
                    if not linea:
                        break
                    self._cola.put(linea)
            except Exception:
                pass
            finally:
                self._cola.put(None)

        def leer_error(flujo):
            total = 0
            try:
                while True:
                    linea = flujo.readline(MAX_LINEA_TOTP)
                    if not linea:
                        break
                    if total < 4000:  # se sigue leyendo (para no bloquear al nucleo) pero se guarda poco
                        self._stderr.append(linea)
                        total += len(linea)
            except Exception:
                pass

        for nombre, destino, flujo in (("salida", leer_salida, self._proc.stdout),
                                       ("error", leer_error, self._proc.stderr)):
            h = threading.Thread(target=destino, args=(flujo,), name=f"bastionlx-gui-totp-{nombre}", daemon=True)
            self._hilos.append(h)
            h.start()

    def _escribir(self, texto: str) -> None:
        with self._e:
            if self._cortado or self._proc is None:
                raise ErrorNucleo(MSG_TOTP_CERRADO)
            try:
                self._proc.stdin.write(texto)
                self._proc.stdin.flush()
            except (OSError, ValueError):
                raise ErrorNucleo("El nucleo ya no esta escuchando") from None

    def _siguiente(self):
        """Una linea de stdout, o None si el nucleo cerro stdout. TiempoAgotado al vencer el plazo total."""
        while True:
            if self._eof:
                return None
            falta = self._limite - self._reloj()
            if falta <= 0:
                raise TiempoAgotado(MSG_PLAZO_TOTP)
            try:
                linea = self._cola.get(timeout=max(0.001, min(falta, self._paso)))
            except queue.Empty:
                continue
            if linea is None:
                self._eof = True
                return None
            if len(linea) > MAX_LINEA_TOTP:
                raise SalidaInvalida("El nucleo devolvio una linea demasiado larga")
            return linea

    @staticmethod
    def _json_o_none(linea):
        if linea is None:
            return None
        try:
            return json.loads(linea)
        except ValueError:
            raise SalidaInvalida("El nucleo devolvio una salida que no es JSON") from None
