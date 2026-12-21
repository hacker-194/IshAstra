from __future__ import annotations

import fnmatch
import os
from pathlib import Path

import yaml

DEFAULT_ALLOWLIST_PATH = Path(__file__).resolve().parents[1] / "data" / "template_allowlist.yaml"


class TemplateAllowlistError(Exception):
    pass


class TemplateAllowlist:
    def __init__(self, config_path: str | Path | None = None):
        if config_path is None:
            config_path = os.environ.get("ISHASTRA_TEMPLATE_ALLOWLIST", DEFAULT_ALLOWLIST_PATH)
        self.config_path = Path(config_path)
        self._nuclei_patterns: list[str] = []
        self._nmap_patterns: list[str] = []
        self._load()

    def _load(self) -> None:
        if not self.config_path.exists():
            raise TemplateAllowlistError(f"Template allowlist config not found: {self.config_path}")

        with self.config_path.open() as f:
            try:
                if self.config_path.suffix in (".yaml", ".yml"):
                    config = yaml.safe_load(f)
                elif self.config_path.suffix == ".json":
                    import json

                    config = json.load(f)
                else:
                    raise TemplateAllowlistError(
                        f"Unsupported config format: {self.config_path.suffix}. Use .yaml, .yml, or .json"
                    )
            except yaml.YAMLError as exc:
                raise TemplateAllowlistError(f"Invalid YAML in allowlist config: {exc}") from exc
            except json.JSONDecodeError as exc:
                raise TemplateAllowlistError(f"Invalid JSON in allowlist config: {exc}") from exc

        if not isinstance(config, dict):
            raise TemplateAllowlistError("Allowlist config must be a YAML/JSON object")

        nuclei = config.get("nuclei", [])
        nmap = config.get("nmap", [])

        if not isinstance(nuclei, list):
            raise TemplateAllowlistError("'nuclei' must be a list of template patterns")
        if not isinstance(nmap, list):
            raise TemplateAllowlistError("'nmap' must be a list of script patterns")

        self._nuclei_patterns = [str(p).strip() for p in nuclei if str(p).strip()]
        self._nmap_patterns = [str(p).strip() for p in nmap if str(p).strip()]

        if not self._nuclei_patterns and not self._nmap_patterns:
            raise TemplateAllowlistError("Allowlist must contain at least one nuclei or nmap pattern")

    @property
    def nuclei_patterns(self) -> tuple[str, ...]:
        return tuple(self._nuclei_patterns)

    @property
    def nmap_patterns(self) -> tuple[str, ...]:
        return tuple(self._nmap_patterns)

    def is_nuclei_allowed(self, template_path: str) -> bool:
        for pattern in self._nuclei_patterns:
            if fnmatch.fnmatch(template_path, pattern):
                return True
            if fnmatch.fnmatch(Path(template_path).name, pattern):
                return True
        return False

    def is_nmap_allowed(self, script_name: str) -> bool:
        return any(fnmatch.fnmatch(script_name, pattern) for pattern in self._nmap_patterns)

    def validate_nuclei_templates(self, template_paths: list[str]) -> tuple[list[str], list[str]]:
        allowed = []
        denied = []
        for path in template_paths:
            if self.is_nuclei_allowed(path):
                allowed.append(path)
            else:
                denied.append(path)
        return allowed, denied

    def validate_nmap_scripts(self, script_names: list[str]) -> tuple[list[str], list[str]]:
        allowed = []
        denied = []
        for name in script_names:
            if self.is_nmap_allowed(name):
                allowed.append(name)
            else:
                denied.append(name)
        return allowed, denied

    def get_allowed_nuclei_args(self, templates_dir: Path) -> list[str]:
        args = []
        for pattern in self._nuclei_patterns:
            matches = list(templates_dir.rglob(pattern))
            for match in matches:
                if match.is_dir() or match.suffix in (".yaml", ".yml"):
                    args.append(str(match))
        return args

    def __repr__(self) -> str:
        return (
            f"TemplateAllowlist(nuclei={len(self._nuclei_patterns)} patterns, "
            f"nmap={len(self._nmap_patterns)} patterns)"
        )


_allowlist: TemplateAllowlist | None = None


def get_allowlist(config_path: str | Path | None = None) -> TemplateAllowlist:
    global _allowlist
    if _allowlist is None or config_path is not None:
        _allowlist = TemplateAllowlist(config_path)
    return _allowlist


def reset_allowlist() -> None:
    global _allowlist
    _allowlist = None
