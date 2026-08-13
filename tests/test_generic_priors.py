from recover_tool.generic_priors import generic_prior_catalog, generic_prior_ids_for_plan
from recover_tool.pipeline import _audit_payload, _empty_detection


def test_generic_prior_catalog_has_source_independent_entries_for_every_format() -> None:
    catalog = generic_prior_catalog()

    assert set(catalog) == {"JPEG", "PDF", "EML"}
    assert all(item["mode"] == "generic_prior" for items in catalog.values() for item in items)
    assert all(item["content_completion"] is False for items in catalog.values() for item in items)


def test_audit_records_the_builtin_generic_prior_catalog(tmp_path) -> None:
    payload = _audit_payload(
        tmp_path / "source.bin",
        0,
        None,
        _empty_detection(),
        {},
        (),
        (),
        None,
        None,
        None,
        (),
    )

    assert payload["generic_priors"] == generic_prior_catalog()
    assert payload["prior_policy"] == {
        "mode": "source_only_plus_generic",
        "network_access": "disabled",
        "same_content_completion": "disabled",
    }


def test_plan_prior_ids_report_only_the_generic_rule_used() -> None:
    assert generic_prior_ids_for_plan(
        "pdf.reportlab_header_repair", ("the source starts with a surviving ReportLab binary PDF comment",)
    ) == ("pdf.iso_32000_classic_xref_and_streams", "pdf.reportlab_header_signature")
    assert generic_prior_ids_for_plan(
        "jpeg.header_topology_recovery", ("SOF2 inferred from surviving progressive SOS chain",)
    ) == ("jpeg.progressive_sos_topology",)
    assert generic_prior_ids_for_plan("jpeg.exact_marker_repair", ()) == ()
