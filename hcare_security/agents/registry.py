"""SecurityAgentRegistry — plugin-style registry for all security agents.

The registry is the central extensibility mechanism of the HCare Security
Intelligence system.  The Planner Agent discovers available threat agents
through the registry; it never imports agent classes directly.

HOW TO ADD A NEW THREAT AGENT:
    1. Create a subclass of BaseSecurityAgent:

           class RansomwareAgent(BaseSecurityAgent):
               threat_type = "RANSOMWARE"
               ...

    2. Register it (one line):

           SecurityAgentRegistry.register("RANSOMWARE", RansomwareAgent)

    3. The Planner, Risk Engine, and Consolidator automatically support
       the new agent without any further changes.

DESIGN:
    - Class-level registry — shared across all instances.
    - Registration is idempotent (re-registering replaces silently).
    - get_agent() returns a fresh instance on each call (stateless agents).
    - list_threats() is what the Planner queries to build its analysis plan.
"""
from __future__ import annotations

from typing import Any, Type

from hcare_security.agents.base_security_agent import BaseSecurityAgent


class SecurityAgentRegistry:
    """Plugin registry for security detection agents.

    All operations are class-level (no instantiation needed).
    """

    _registry: dict[str, Type[BaseSecurityAgent]] = {}

    @classmethod
    def register(
        cls,
        threat_type: str,
        agent_class: Type[BaseSecurityAgent],
    ) -> None:
        """Register an agent class under a threat type key.

        Args:
            threat_type:  Machine-readable key e.g. "ACCOUNT_TAKEOVER"
            agent_class:  The BaseSecurityAgent subclass (not an instance)
        """
        if not issubclass(agent_class, BaseSecurityAgent):
            raise TypeError(
                f"{agent_class.__name__} must subclass BaseSecurityAgent"
            )
        cls._registry[threat_type] = agent_class

    @classmethod
    def get_agent(cls, threat_type: str) -> BaseSecurityAgent:
        """Return a fresh agent instance for the given threat type.

        Raises:
            KeyError: if the threat type is not registered.
        """
        if threat_type not in cls._registry:
            raise KeyError(
                f"No agent registered for threat type '{threat_type}'. "
                f"Registered: {list(cls._registry.keys())}"
            )
        return cls._registry[threat_type]()

    @classmethod
    def get_all_agents(cls) -> list[BaseSecurityAgent]:
        """Return a fresh instance of every registered agent."""
        return [agent_cls() for agent_cls in cls._registry.values()]

    @classmethod
    def list_threats(cls) -> list[dict[str, str]]:
        """Return a list of registered threat descriptors for the Planner.

        Each entry:
            {
                "threat_type": "ACCOUNT_TAKEOVER",
                "threat_label": "Account Takeover",
                "description": "...",
                "agent_class": "AccountTakeoverAgent",
            }
        """
        result = []
        for threat_type, agent_cls in cls._registry.items():
            result.append({
                "threat_type": threat_type,
                "threat_label": getattr(agent_cls, "threat_label", threat_type),
                "description": getattr(agent_cls, "description", ""),
                "agent_class": agent_cls.__name__,
            })
        return result

    @classmethod
    def is_registered(cls, threat_type: str) -> bool:
        """Check whether a threat type has a registered agent."""
        return threat_type in cls._registry

    @classmethod
    def clear(cls) -> None:
        """Clear all registrations (used in tests only)."""
        cls._registry.clear()

    @classmethod
    def count(cls) -> int:
        """Number of registered agents."""
        return len(cls._registry)


__all__ = ["SecurityAgentRegistry"]
