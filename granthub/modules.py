from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


GRANTS = "grants"
CONFORMIA = "conformia"


@dataclass(frozen=True)
class ProductModule:
    id: str
    name: str
    description: str


CATALOG = {
    GRANTS: ProductModule(
        id=GRANTS,
        name="GrantHub",
        description="Governo delle richieste, delle approvazioni e delle abilitazioni applicative.",
    ),
    CONFORMIA: ProductModule(
        id=CONFORMIA,
        name="Conformia",
        description="Adempimenti GDPR, trattamenti, schede privacy e Registro art. 30.",
    ),
}


class ModuleRegistry:
    """Immutable installation-level product module configuration."""

    def __init__(self, enabled: Iterable[str]) -> None:
        normalized = {self._normalize(value) for value in enabled if value.strip()}
        unknown = normalized - CATALOG.keys()
        if unknown:
            raise ValueError(f"Moduli non riconosciuti: {', '.join(sorted(unknown))}")
        if not normalized:
            raise ValueError("Abilitare almeno un modulo tra grants e conformia.")
        self._enabled = frozenset(normalized)

    @classmethod
    def parse(cls, value: str | Iterable[str] | None) -> "ModuleRegistry":
        if value is None:
            return cls(CATALOG.keys())
        values = value.split(",") if isinstance(value, str) else value
        return cls(values)

    @staticmethod
    def _normalize(value: str) -> str:
        normalized = value.strip().lower()
        return CONFORMIA if normalized == "gdpr" else normalized

    def enabled(self, module_id: str) -> bool:
        return module_id in self._enabled

    def payload(self) -> dict:
        return {
            "modules": [
                {
                    "id": module.id,
                    "name": module.name,
                    "description": module.description,
                    "enabled": module.id in self._enabled,
                }
                for module in CATALOG.values()
            ],
            "integration": {
                "native": self.enabled(GRANTS) and self.enabled(CONFORMIA),
                "description": "Conformia arricchisce il catalogo software e abilita richieste aggregate per trattamento."
                if self.enabled(GRANTS) and self.enabled(CONFORMIA)
                else None,
            },
        }
