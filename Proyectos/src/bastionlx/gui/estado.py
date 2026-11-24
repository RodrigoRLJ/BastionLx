"""Estado de la sesion en memoria (Fase 5, bloque 5.2) SIN Tkinter.

La cuenta atras es LOCAL y solo orientativa: la verdad la tiene el nucleo (bastionado/sesiones.py), que valida los
plazos en cada comando. Las constantes son copia de las suyas. La interfaz NO debe llamar a `sesion` de forma
periodica: cada comando autenticado renueva la inactividad en el nucleo y la sesion no caducaria nunca. Se llama a
`sesion` al entrar, tras una accion del usuario o cuando el usuario lo pida (actualizar_desde).

El token solo vive aqui (atributo privado); repr y str no lo incluyen. El reloj lo pasa siempre el llamador.
"""

INACTIVIDAD = 900  # = sesiones.INACTIVIDAD (15 minutos)
MAXIMO_ABSOLUTO = 14400  # = sesiones.MAXIMO_ABSOLUTO (4 horas)


def _entero(datos: dict, clave: str) -> int:
    v = datos.get(clave)
    if type(v) is not int or v < 0:
        raise ValueError("datos de sesion no validos")
    return v


class EstadoSesion:
    def __init__(self):
        self._token = ""
        self._usuario = ""
        self._restringida = False
        self._apertura = 0.0  # instante (segun el reloj inyectado) equivalente a la creacion de la sesion
        self._ultima = 0.0  # instante de la ultima accion con exito

    def __repr__(self) -> str:
        return f"EstadoSesion(abierta={self.abierta}, restringida={self._restringida})"

    __str__ = __repr__

    @property
    def abierta(self) -> bool:
        return bool(self._token)

    @property
    def token(self) -> str:
        return self._token

    @property
    def usuario(self) -> str:
        return self._usuario

    @property
    def restringida(self) -> bool:
        return self._restringida

    def _ajustar(self, datos: dict, ahora: float) -> None:
        inact, maximo = _entero(datos, "segundos_inactividad_restantes"), _entero(datos, "segundos_maximo_restantes")
        self._ultima = ahora - (INACTIVIDAD - min(inact, INACTIVIDAD))
        self._apertura = ahora - (MAXIMO_ABSOLUTO - min(maximo, MAXIMO_ABSOLUTO))

    def abrir(self, token: str, datos_sesion: dict, ahora: float) -> None:
        """Datos de `sesion --json`. Si faltan los plazos reales se parte de los plazos completos."""
        if not isinstance(token, str) or not token:
            raise ValueError("token no valido")
        if not isinstance(datos_sesion.get("usuario"), str) or type(datos_sesion.get("restringida")) is not bool:
            raise ValueError("datos de sesion no validos")
        self.cerrar()
        self._token = token
        self._usuario = datos_sesion["usuario"]
        self._restringida = datos_sesion["restringida"]
        self._apertura = self._ultima = ahora
        if "segundos_inactividad_restantes" in datos_sesion:
            try:
                self._ajustar(datos_sesion, ahora)
            except ValueError:
                self.cerrar()
                raise

    def tocar(self, ahora: float) -> None:
        """Una accion con exito renueva SOLO la inactividad local (el maximo absoluto no se renueva)."""
        if self.abierta:
            self._ultima = ahora

    def restante(self, ahora: float) -> tuple[int, int]:
        """(segundos de inactividad, segundos hasta el maximo), nunca negativos."""
        if not self.abierta:
            return 0, 0
        inact = INACTIVIDAD - max(0.0, ahora - self._ultima)
        maximo = MAXIMO_ABSOLUTO - max(0.0, ahora - self._apertura)
        return max(0, int(inact)), max(0, int(maximo))

    def caducada(self, ahora: float) -> bool:
        """Con sesion abierta: True si se agoto la inactividad o el maximo. Sin sesion: False."""
        if not self.abierta:
            return False
        return min(self.restante(ahora)) <= 0

    def actualizar_desde(self, datos_sesion: dict, ahora: float) -> None:
        """Ajusta la cuenta atras con los numeros reales de `sesion --json`."""
        if not self.abierta:
            return
        if type(datos_sesion.get("restringida")) is not bool:
            raise ValueError("datos de sesion no validos")
        self._ajustar(datos_sesion, ahora)
        self._restringida = datos_sesion["restringida"]

    def cerrar(self) -> None:
        self._token = ""
        self._usuario = ""
        self._restringida = False
        self._apertura = self._ultima = 0.0
