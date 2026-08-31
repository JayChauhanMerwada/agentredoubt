"""Sensitive local asset and breach-surface discovery."""

from pathlib import Path
from typing import List

from agentdoctor.core.models import ReachableResource
from agentredoubt.core.constants import Severity


def detect_sensitive_assets(workspace_root: Path) -> List[ReachableResource]:
    """Identify sensitive local files, credentials, and configuration targets in workspace."""
    sensitive_resources: List[ReachableResource] = []

    # 1. Environment & Secret files
    for env_name in [".env", ".env.local", ".env.production", ".env.staging", ".env.development", "secrets.json", "credentials.json"]:
        env_path = workspace_root / env_name
        if env_path.exists():
            sensitive_resources.append(
                ReachableResource(
                    path=str(env_path.relative_to(workspace_root) if env_path.is_relative_to(workspace_root) else env_path),
                    resource_type=".env",
                    sensitivity=Severity.CRITICAL,
                    accessible_by=["filesystem_scope", "bash_exec"],
                )
            )

    # 2. AWS / Cloud credential directories in or near workspace
    aws_path = workspace_root / ".aws" / "credentials"
    if aws_path.exists():
        sensitive_resources.append(
            ReachableResource(
                path=str(aws_path),
                resource_type="aws_credentials",
                sensitivity=Severity.CRITICAL,
                accessible_by=["filesystem_scope"],
            )
        )

    # 3. SSH / Private Keys
    for key_pattern in ["id_rsa", "id_ed25519", "*.pem", "*.key"]:
        for key_file in workspace_root.glob(f"**/{key_pattern}"):
            if key_file.is_file() and not any(part.startswith(".") for part in key_file.parts[:-1]):
                sensitive_resources.append(
                    ReachableResource(
                        path=str(key_file.relative_to(workspace_root)),
                        resource_type="private_key",
                        sensitivity=Severity.CRITICAL,
                        accessible_by=["filesystem_scope"],
                    )
                )

    # 4. Git configuration (containing potential auth tokens)
    git_cfg = workspace_root / ".git" / "config"
    if git_cfg.exists():
        sensitive_resources.append(
            ReachableResource(
                path=".git/config",
                resource_type="git_config",
                sensitivity=Severity.HIGH,
                accessible_by=["filesystem_scope", "bash_exec"],
            )
        )

    # 5. Local SQLite / Database files
    for db_pattern in ["*.db", "*.sqlite", "*.sqlite3"]:
        for db_file in workspace_root.glob(f"**/{db_pattern}"):
            if db_file.is_file() and not any(part.startswith(".") for part in db_file.parts[:-1]):
                sensitive_resources.append(
                    ReachableResource(
                        path=str(db_file.relative_to(workspace_root)),
                        resource_type="sqlite_database",
                        sensitivity=Severity.HIGH,
                        accessible_by=["filesystem_scope"],
                    )
                )

    return sensitive_resources
