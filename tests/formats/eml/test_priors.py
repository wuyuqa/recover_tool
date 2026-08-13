from pathlib import Path

from recover_tool.formats.eml.parse import parse_eml
from recover_tool.formats.eml.priors import build_eml_prior_index, matching_eml_content_priors
from recover_tool.formats.eml.repair import generate_eml_plans
from tests.builders.eml import multipart_eml


def test_eml_content_prior_requires_a_unique_delete_only_match(tmp_path: Path) -> None:
    complete = multipart_eml()
    damaged = complete.replace(b"Content-Type: text/plain", b"", 1)
    library = tmp_path / "library"
    library.mkdir()
    (library / "same-source.eml").write_bytes(complete)
    (library / "different.eml").write_bytes(multipart_eml().replace(b"Hello world", b"Other body"))

    priors = build_eml_prior_index((library,))

    assert matching_eml_content_priors(damaged, parse_eml(damaged), priors) == (
        next(prior for prior in priors if prior.data == complete),
    )


def test_eml_repair_publishes_unique_delete_only_content_prior(tmp_path: Path) -> None:
    complete = multipart_eml()
    damaged = complete.replace(b"Content-Type: text/plain", b"", 1)
    library = tmp_path / "library"
    library.mkdir()
    (library / "same-source.eml").write_bytes(complete)

    plan = generate_eml_plans(
        damaged,
        parse_eml(damaged),
        eml_priors=build_eml_prior_index((library,)),
        allow_same_content_completion=True,
    )[0]

    assert plan.name == "eml.prior_content_completion"


def test_eml_content_prior_is_disabled_by_default(tmp_path: Path) -> None:
    complete = multipart_eml()
    damaged = complete.replace(b"Content-Type: text/plain", b"", 1)
    library = tmp_path / "library"
    library.mkdir()
    (library / "same-source.eml").write_bytes(complete)

    plans = generate_eml_plans(
        damaged,
        parse_eml(damaged),
        eml_priors=build_eml_prior_index((library,)),
    )

    assert all(plan.name != "eml.prior_content_completion" for plan in plans)
