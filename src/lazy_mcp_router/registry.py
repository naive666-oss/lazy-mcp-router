from __future__ import annotations

from dataclasses import dataclass

from lazy_mcp_router.models import BackendConfig, BackendRuntime


@dataclass
class Registry:
    backends: dict[str, BackendConfig]
    runtimes: dict[str, BackendRuntime]

    @classmethod
    def from_configs(cls, configs: list[BackendConfig]) -> Registry:
        return cls(
            backends={config.backend_id: config for config in configs},
            runtimes={config.backend_id: BackendRuntime() for config in configs},
        )

    def get_backend(self, backend_id: str) -> BackendConfig:
        return self.backends[backend_id]

    def get_runtime(self, backend_id: str) -> BackendRuntime:
        return self.runtimes[backend_id]
