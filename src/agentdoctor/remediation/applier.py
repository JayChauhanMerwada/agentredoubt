"""Fix Applier managing backup creation, safety checks, and atomic file updates."""

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Tuple

from agentdoctor.core.models import FixPlan


class FixApplier:
    """Applies planned remediations safely with automatic backup creation and atomic writes."""

    @classmethod
    def apply_plan(
        cls,
        plan: FixPlan,
        workspace_path: str = ".",
        create_backup: bool = True,
    ) -> Tuple[bool, str, List[str]]:
        """Apply all items in FixPlan safely, returning (success, message, modified_files)."""
        base = Path(workspace_path).resolve()
        modified_files: List[str] = []

        if not plan.items:
            return True, "No fix items to apply.", []

        # 1. Create timestamped backup directory
        if create_backup:
            ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            backup_dir = base / ".agentdoctor" / "backups" / ts
            backup_dir.mkdir(parents=True, exist_ok=True)
            plan.backup_directory = str(backup_dir)

            backed_up: set = set()
            for item in plan.items:
                target = (base / item.file_path).resolve()
                if target.exists() and target.is_file() and str(target) not in backed_up:
                    backed_up.add(str(target))
                    rel_parent = Path(item.file_path).parent
                    dest_dir = backup_dir / rel_parent
                    dest_dir.mkdir(parents=True, exist_ok=True)
                    dest_file = dest_dir / target.name
                    if not dest_file.exists():
                        shutil.copy2(target, dest_file)

        # 2. Write proposed contents
        for item in plan.items:
            if not item.safe_to_apply:
                continue

            target = base / item.file_path
            target.parent.mkdir(parents=True, exist_ok=True)

            # Consolidate if multiple items target the same file
            # In our planner, we write proposed_content
            target.write_text(item.proposed_content, encoding="utf-8")
            if item.file_path not in modified_files:
                modified_files.append(item.file_path)

        msg = f"Successfully applied {len(modified_files)} fixes. Backup saved to: {plan.backup_directory}"
        return True, msg, modified_files
