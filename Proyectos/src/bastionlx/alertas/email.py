"""Notificador por correo (smtplib). Toda la configuracion sensible llega por variables de entorno."""
import os
import re
import smtplib
import ssl
import sys
from email.message import EmailMessage
from typing import Callable, Mapping

from bastionlx.alertas.base import Notificador

PUERTO_POR_DEFECTO = 587
TIMEOUT = 30
OBLIGATORIAS = (
    "BASTIONLX_SMTP_HOST", "BASTIONLX_SMTP_USUARIO", "BASTIONLX_SMTP_CLAVE",
    "BASTIONLX_MAIL_DE", "BASTIONLX_MAIL_PARA",
)
ORDEN = {"critico": 0, "sospechoso": 1}
# parte local sin espacios ni @, un solo @, dominio con al menos un punto y etiquetas no vacias
_DIRECCION = re.compile(r"[^@\s]+@[^@\s.]+(\.[^@\s.]+)+")
MENSAJE_CREDENCIALES = (
    "credenciales SMTP rechazadas; para Gmail se necesita una contrasena de aplicacion "
    "de 16 caracteres sin espacios (no la contrasena normal)"
)


class ErrorNotificador(Exception):
    """Fallo de entrega; el mensaje nunca contiene la clave SMTP."""


def _una_linea(texto) -> str:
    """Sin saltos de linea: evita la inyeccion de cabeceras."""
    return " ".join(str(texto).split())


def _fabrica_por_defecto(host: str, puerto: int) -> smtplib.SMTP:
    return smtplib.SMTP(host, puerto, timeout=TIMEOUT)


class NotificadorEmail(Notificador):
    """fabrica_smtp(host, puerto) devuelve un objeto tipo smtplib.SMTP (inyectable en tests)."""

    def __init__(self, entorno: Mapping[str, str] | None = None,
                 fabrica_smtp: Callable[[str, int], smtplib.SMTP] | None = None):
        self._env = os.environ if entorno is None else entorno
        self._fabrica = fabrica_smtp or _fabrica_por_defecto

    def faltantes(self) -> list[str]:
        """Nombres (nunca valores) de las variables obligatorias sin definir o vacias."""
        return [n for n in OBLIGATORIAS if not self._env.get(n, "").strip()]

    @property
    def configurado(self) -> bool:
        return not self.faltantes()

    def _destinatarios(self) -> list[str]:
        return [d for d in (x.strip() for x in self._env["BASTIONLX_MAIL_PARA"].split(",")) if d]

    def _validar_direcciones(self) -> None:
        """Falla antes de conectar; las direcciones no son secretos, se nombran en el error."""
        candidatas = [("BASTIONLX_MAIL_DE", self._env["BASTIONLX_MAIL_DE"].strip())]
        candidatas += [("BASTIONLX_MAIL_PARA", d) for d in self._destinatarios()]
        for nombre, direccion in candidatas:
            if not _DIRECCION.fullmatch(direccion):
                raise ErrorNotificador(f"{nombre} contiene una direccion no valida: {direccion!r}")
        if not self._destinatarios():
            raise ErrorNotificador("BASTIONLX_MAIL_PARA no contiene ningun destinatario")

    def _puerto(self) -> int:
        texto = self._env.get("BASTIONLX_SMTP_PORT", "").strip() or str(PUERTO_POR_DEFECTO)
        if not texto.isdigit():
            raise ErrorNotificador("BASTIONLX_SMTP_PORT no es un numero")
        return int(texto)

    def _redactar(self, texto: str) -> str:
        clave = self._env.get("BASTIONLX_SMTP_CLAVE", "")
        return texto.replace(clave, "***") if clave else texto

    def _mensaje(self, hallazgos: list[dict], destinatarios: list[str]) -> EmailMessage:
        ordenados = sorted(hallazgos, key=lambda h: ORDEN.get(h["severidad"], 2))  # estable
        primero = ordenados[0]
        asunto = f"[bastionlx] {primero['severidad'].upper()}: {primero['regla']}"
        if len(ordenados) > 1:
            asunto += f" (+{len(ordenados) - 1} mas)"
        msg = EmailMessage()
        msg["Subject"] = _una_linea(asunto)
        msg["From"] = self._env["BASTIONLX_MAIL_DE"].strip()
        msg["To"] = ", ".join(destinatarios)
        msg.set_content("\n".join(
            f"[{h['severidad']}] {h['regla']}: {_una_linea(h['detalle'])} (huella {h['huella']})" for h in ordenados
        ) + "\n")
        return msg

    def enviar(self, hallazgo: dict) -> None:
        self.enviar_lote([hallazgo])

    def enviar_lote(self, hallazgos: list[dict]) -> None:
        """Un solo correo con todos los hallazgos, criticos primero."""
        if not hallazgos:
            return
        faltan = self.faltantes()
        if faltan:
            raise ErrorNotificador("correo no configurado, faltan variables: " + ", ".join(faltan))
        try:
            self._enviar(hallazgos)
        except ErrorNotificador:
            raise
        except Exception as e:  # smtplib, ssl, socket...: se reescribe sin secretos ni cadena de excepciones
            raise ErrorNotificador(self._redactar(f"envio de correo fallido: {type(e).__name__}: {_una_linea(e)}")) from None

    def _enviar(self, hallazgos: list[dict]) -> None:
        env = self._env
        self._validar_direcciones()
        destinatarios = self._destinatarios()
        msg = self._mensaje(hallazgos, destinatarios)
        inseguro = env.get("BASTIONLX_SMTP_INSEGURO") == "1"
        smtp = self._fabrica(env["BASTIONLX_SMTP_HOST"], self._puerto())
        try:
            smtp.ehlo()
            if inseguro:
                print("Aviso: BASTIONLX_SMTP_INSEGURO=1: el correo se envia SIN cifrar", file=sys.stderr)
            else:
                if not smtp.has_extn("starttls"):
                    raise ErrorNotificador(
                        "el servidor SMTP no ofrece STARTTLS; para permitir texto claro define BASTIONLX_SMTP_INSEGURO=1"
                    )
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
            try:
                smtp.login(env["BASTIONLX_SMTP_USUARIO"], env["BASTIONLX_SMTP_CLAVE"])
            except (smtplib.SMTPAuthenticationError, smtplib.SMTPServerDisconnected):
                raise ErrorNotificador(MENSAJE_CREDENCIALES) from None
            smtp.send_message(msg, to_addrs=destinatarios)
        finally:
            try:
                smtp.quit()
            except Exception:
                pass
