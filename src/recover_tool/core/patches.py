from __future__ import annotations

from recover_tool.core.model import PatchPlan


def apply_patch_plan(source: bytes, plan: PatchPlan) -> bytes:
    operations = sorted(plan.operations, key=lambda op: (op.offset, op.delete_length))
    cursor = 0
    output: list[bytes] = []
    for operation in operations:
        if operation.offset < cursor:
            raise ValueError("patch operations overlap")
        if operation.offset + operation.delete_length > len(source):
            raise ValueError("patch operation exceeds source")
        output.append(source[cursor : operation.offset])
        output.append(operation.data)
        cursor = operation.offset + operation.delete_length
    output.append(source[cursor:])
    return b"".join(output)
