import smtplib

import pytest

from bastionlx.alertas.email import ErrorNotificador, NotificadorEmail

CLAVE = "s3cr3to-MUY-unico"
ENTORNO = {
    "BASTIONLX_SMTP_HOST": "smtp.ejemplo.org",
    "BASTIONLX_SMTP_USUARIO": "alertas",
    "BASTIONLX_SMTP_CLAVE": CLAVE,
    "BASTIONLX_MAIL_DE": "bastionlx@ejemplo.org",
    "BASTIONLX_MAIL_PARA": "a@ejemplo.org, b@ejemplo.org",
}


class SmtpFalso:
    def __init__(self, starttls=True, fallo_login=None):
        self.eventos, self.mensajes = [], []
        self._starttls, self._fallo_login = starttls, fallo_login

    def ehlo(self):
        self.eventos.append("ehlo")

    def has_extn(self, nombre):
        return self._starttls and nombre == "starttls"

    def starttls(self, context=None):
        assert context is not None and context.check_hostname and context.verify_mode.name == "CERT_REQUIRED"
        self.eventos.append("starttls")

    def login(self, usuario, clave):
        self.eventos.append("login")
        if self._fallo_login:
            raise smtplib.SMTPAuthenticationError(535, f"rechazada la clave {clave}".encode())

    def send_message(self, msg, to_addrs=None):
        self.eventos.append("send")
        self.mensajes.append((msg, to_addrs))

    def quit(self):
        self.eventos.append("quit")


def _notificador(smtp, **extra):
    llamadas = []

    def fabrica(host, puerto):
        llamadas.append((host, puerto))
        return smtp

    return NotificadorEmail({**ENTORNO, **extra}, fabrica), llamadas


def _h(sev, regla="R", detalle="d", huella="h"):
    return {"severidad": sev, "regla": regla, "detalle": detalle, "huella": huella}


def test_un_solo_correo_agrupado_criticos_primero():
    smtp = SmtpFalso()
    n, llamadas = _notificador(smtp)
    n.enviar_lote([_h("sospechoso", "SOSP-1"), _h("critico", "CRIT-1"), _h("sospechoso", "SOSP-2")])
    assert len(smtp.mensajes) == 1
    assert llamadas == [("smtp.ejemplo.org", 587)]
    msg, destinatarios = smtp.mensajes[0]
    assert destinatarios == ["a@ejemplo.org", "b@ejemplo.org"]
    cuerpo = msg.get_content()
    assert cuerpo.index("CRIT-1") < cuerpo.index("SOSP-1") < cuerpo.index("SOSP-2")
    assert msg["Subject"] == "[bastionlx] CRITICO: CRIT-1 (+2 mas)"
    assert smtp.eventos == ["ehlo", "starttls", "ehlo", "login", "send", "quit"]


def test_puerto_configurable():
    n, llamadas = _notificador(SmtpFalso(), BASTIONLX_SMTP_PORT="2525")
    n.enviar_lote([_h("critico")])
    assert llamadas == [("smtp.ejemplo.org", 2525)]


def test_sin_starttls_se_rechaza_y_no_hay_login():
    smtp = SmtpFalso(starttls=False)
    n, _ = _notificador(smtp)
    with pytest.raises(ErrorNotificador, match="STARTTLS"):
        n.enviar_lote([_h("critico")])
    assert "login" not in smtp.eventos and smtp.mensajes == []


def test_inseguro_solo_con_variable_y_avisa(capsys):
    smtp = SmtpFalso(starttls=False)
    n, _ = _notificador(smtp, BASTIONLX_SMTP_INSEGURO="1")
    n.enviar_lote([_h("critico")])
    assert len(smtp.mensajes) == 1 and "starttls" not in smtp.eventos
    err = capsys.readouterr().err
    assert "SIN cifrar" in err and CLAVE not in err


def test_variables_faltantes_listan_nombres_sin_valores():
    n = NotificadorEmail({"BASTIONLX_SMTP_HOST": "h", "BASTIONLX_SMTP_CLAVE": CLAVE}, lambda *a: pytest.fail("no debe conectar"))
    assert not n.configurado
    assert n.faltantes() == ["BASTIONLX_SMTP_USUARIO", "BASTIONLX_MAIL_DE", "BASTIONLX_MAIL_PARA"]
    with pytest.raises(ErrorNotificador) as e:
        n.enviar_lote([_h("critico")])
    assert "BASTIONLX_SMTP_USUARIO" in str(e.value) and CLAVE not in str(e.value)


def test_cabeceras_con_salto_de_linea_saneadas():
    smtp = SmtpFalso()
    n, _ = _notificador(smtp)
    n.enviar_lote([_h("critico", regla="R\r\nBcc: evil@ejemplo.org")])
    msg, _ = smtp.mensajes[0]
    assert msg["Bcc"] is None
    for cabecera in ("Subject", "From", "To"):
        assert "\n" not in msg[cabecera] and "\r" not in msg[cabecera]


def test_la_clave_nunca_aparece_en_excepciones_ni_stderr(capsys):
    smtp = SmtpFalso(fallo_login=True)
    n, _ = _notificador(smtp)
    with pytest.raises(ErrorNotificador) as e:
        n.enviar_lote([_h("critico")])
    assert CLAVE not in str(e.value) and CLAVE not in repr(e.value)
    assert e.value.__cause__ is None and e.value.__suppress_context__
    assert smtp.eventos[-1] == "quit"
    capturado = capsys.readouterr()
    assert CLAVE not in capturado.err and CLAVE not in capturado.out


@pytest.mark.parametrize("variable, valor, invalida", [
    ("BASTIONLX_MAIL_DE", "sin-arroba.ejemplo.org", "sin-arroba.ejemplo.org"),
    ("BASTIONLX_MAIL_DE", "a@b@ejemplo.org", "a@b@ejemplo.org"),
    ("BASTIONLX_MAIL_DE", "x@ejemplo.org\r\nBcc: evil@ejemplo.org", "Bcc"),
    ("BASTIONLX_MAIL_PARA", "a@ejemplo.org, b c@ejemplo.org", "b c@ejemplo.org"),
    ("BASTIONLX_MAIL_PARA", "a@ejemplo.org, b@ejemplo", "b@ejemplo"),
    ("BASTIONLX_MAIL_PARA", "a@ejemplo.org,b@ejemplo.org\nc@ejemplo.org", "c@ejemplo.org"),
    ("BASTIONLX_MAIL_PARA", "a@ejemplo.org, @ejemplo.org", "@ejemplo.org"),
    ("BASTIONLX_MAIL_PARA", "a@ejemplo.org, b@.org", "b@.org"),
    ("BASTIONLX_MAIL_PARA", "a@@ejemplo.org", "a@@ejemplo.org"),
])
def test_direcciones_invalidas_fallan_antes_de_conectar(variable, valor, invalida):
    n = NotificadorEmail({**ENTORNO, variable: valor}, lambda *a: pytest.fail("no debe conectar"))
    with pytest.raises(ErrorNotificador) as e:
        n.enviar_lote([_h("critico")])
    assert variable in str(e.value) and invalida in str(e.value) and CLAVE not in str(e.value)


def test_direcciones_validas_con_varios_destinatarios():
    smtp = SmtpFalso()
    n, _ = _notificador(smtp, BASTIONLX_MAIL_PARA="a@ejemplo.org, b.c+d@sub.ejemplo.org ,e@x.co,")
    n.enviar_lote([_h("critico")])
    assert smtp.mensajes[0][1] == ["a@ejemplo.org", "b.c+d@sub.ejemplo.org", "e@x.co"]


@pytest.mark.parametrize("excepcion", [
    smtplib.SMTPAuthenticationError(535, f"rechazada la clave {CLAVE}".encode()),
    smtplib.SMTPServerDisconnected(f"Connection unexpectedly closed {CLAVE}"),
])
def test_credenciales_rechazadas_mensaje_para_gmail_sin_clave(excepcion):
    class Smtp(SmtpFalso):
        def login(self, usuario, clave):
            self.eventos.append("login")
            raise excepcion

    smtp = Smtp()
    n, _ = _notificador(smtp)
    with pytest.raises(ErrorNotificador) as e:
        n.enviar_lote([_h("critico")])
    texto = str(e.value)
    assert "credenciales SMTP rechazadas" in texto and "Gmail" in texto
    assert "contrasena de aplicacion de 16 caracteres sin espacios" in texto
    assert CLAVE not in texto and CLAVE not in repr(e.value) and e.value.__cause__ is None
    assert smtp.eventos == ["ehlo", "starttls", "ehlo", "login", "quit"]
