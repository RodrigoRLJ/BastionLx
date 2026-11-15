"""Decision de aprobar una solicitud (plan Fase 3, 1): punto de extension para la Fase 4.

El ejecutor llama a Aprobador.aprobar(solicitud, admin) tras validar la solicitud y antes de auditar y
ejecutar. Si devuelve False no se ejecuta nada. La Fase 4 anadira aqui un aprobador que pida el TOTP del
admin (p. ej. AprobadorTotp(Aprobador)) sin cambiar el ejecutor ni el CLI.
"""
from bastionlx.bastionado.roles import Admin


class Aprobador:
    """Interfaz: decide si `admin` confirma la aprobacion de `solicitud` (dict de Solicitudes)."""

    def aprobar(self, solicitud: dict, admin: Admin) -> bool:
        raise NotImplementedError


class AprobadorDirecto(Aprobador):
    """Por defecto (Fase 3): ser admin basta, siempre aprueba."""

    def aprobar(self, solicitud: dict, admin: Admin) -> bool:
        return True
