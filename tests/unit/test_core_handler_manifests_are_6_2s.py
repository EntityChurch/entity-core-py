"""The core handlers' interfaces are §6.2's (arch `-08-r` §3).

§6.2 gives `unregister`, `revoke` and `configure` an `input_type` and no
`output_type`, and tree `put` no declared types (`{...}`). py's manifests
named `system/tree/put-result` and `system/protocol/status` there, which §6.2
does not name and no document defines. `output_type` is optional on an
operation spec (§3.7), so an operation that declares none says only what the
text says.

The result entities the handlers return are not this row: a result's shape is
wire-visible and the text names no type for it either.
"""

from __future__ import annotations

from entity_handlers.manifest import (
    CAPABILITY_HANDLER_MANIFEST,
    HANDLERS_HANDLER_MANIFEST,
    TREE_HANDLER_MANIFEST,
)

#: (manifest, operation, the output_type §6.2 declares, or None)
_SECTION_6_2 = [
    (HANDLERS_HANDLER_MANIFEST, "register", "system/handler/register-result"),
    (HANDLERS_HANDLER_MANIFEST, "unregister", None),
    (CAPABILITY_HANDLER_MANIFEST, "request", "system/capability/grant"),
    (CAPABILITY_HANDLER_MANIFEST, "revoke", None),
    (CAPABILITY_HANDLER_MANIFEST, "configure", None),
    (CAPABILITY_HANDLER_MANIFEST, "delegate", "system/capability/grant"),
]

#: Named by no document; neither may appear in a core handler's manifest.
_UNDEFINED = {"system/tree/put-result", "system/protocol/status"}


def test_each_core_operation_declares_section_6_2s_output_type():
    for manifest, op, expected in _SECTION_6_2:
        spec = manifest.data["operations"][op]
        assert spec.get("output_type") == expected, (manifest.data["pattern"], op, spec)


def test_no_core_manifest_names_a_type_no_document_defines():
    for manifest in (TREE_HANDLER_MANIFEST, HANDLERS_HANDLER_MANIFEST, CAPABILITY_HANDLER_MANIFEST):
        for op, spec in manifest.data["operations"].items():
            named = {spec.get("input_type"), spec.get("output_type")}
            assert not (named & _UNDEFINED), (manifest.data["pattern"], op, spec)
