"""DEXX Agente SOC — agente defensivo de cibersegurança (versão enxuta)."""
from .orchestrator import Orchestrator, ApprovalRequired
__all__ = ["Orchestrator", "ApprovalRequired"]
__version__ = "0.3.1"
