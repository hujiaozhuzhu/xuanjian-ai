"""Execution preflight and integrity manifest package."""

from .manifest import (
    MANIFEST_VERSION,
    STATUS_FAIL_CLOSED,
    STATUS_PASSED,
    calculate_manifest_sha256,
    create_manifest,
    generate_manifest,
    hash_rules,
    verify_manifest,
)
from .preflight import (
    DEFAULT_MODULES,
    PreflightError,
    preflight,
    require_preflight,
    run_preflight,
)
from .checklist import (
    ALLOWED_STATUSES,
    CHECKLIST_INDEX,
    CHECKLIST_ITEMS,
    CHECKLIST_VERSION,
    STATUS_ABSENT,
    STATUS_FOUND,
    STATUS_NA,
    ChecklistItem,
    build_template,
    validate_checklist,
)

__all__ = [
    "ALLOWED_STATUSES",
    "CHECKLIST_INDEX",
    "CHECKLIST_ITEMS",
    "CHECKLIST_VERSION",
    "DEFAULT_MODULES",
    "MANIFEST_VERSION",
    "PreflightError",
    "STATUS_ABSENT",
    "STATUS_FAIL_CLOSED",
    "STATUS_FOUND",
    "STATUS_NA",
    "STATUS_PASSED",
    "ChecklistItem",
    "build_template",
    "calculate_manifest_sha256",
    "create_manifest",
    "generate_manifest",
    "hash_rules",
    "preflight",
    "require_preflight",
    "run_preflight",
    "validate_checklist",
    "verify_manifest",
]
