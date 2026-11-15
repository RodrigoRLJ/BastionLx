"""Interfaz de notificadores y seleccion de hallazgos a notificar."""

SEVERIDADES_ALERTA = frozenset({"sospechoso", "critico"})


class Notificador:
    """Interfaz: cada canal de alerta implementa enviar(hallazgo)."""

    def enviar(self, hallazgo: dict) -> None:
        raise NotImplementedError

    def enviar_lote(self, hallazgos: list[dict]) -> None:
        """Entrega todos los hallazgos de un scan; por defecto uno a uno."""
        for h in hallazgos:
            self.enviar(h)


def seleccionar(hallazgos: list[dict], vistos: set[str]) -> list[dict]:
    """Criticos siempre; sospechosos solo si su huella no esta en vistos; normales nunca."""
    return [
        h for h in hallazgos
        if h["severidad"] == "critico"
        or (h["severidad"] == "sospechoso" and h["huella"] not in vistos)
    ]
