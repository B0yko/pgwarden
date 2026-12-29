"""Policy files and operator commands must have one interpretation."""

from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from pgwarden.cli import app
from pgwarden.config import Config, ConfigError, load_config

UPSTREAM = {"issuer": "https://id.example", "name": "corp", "client_id": "gateway"}
BASE = """public_url: https://pg.example
upstream: {issuer: https://id.example, name: corp, client_id: gateway}
"""


@pytest.mark.parametrize(
    "extra",
    [
        "public_url: https://different.example",
        "read: {row_cap: 10, row_cap: 100}",
        "masking:\n  columns:\n    public.customers.name: name\n    public.customers.name: redact",
        "read: &recursive {row_cap: *recursive}",
        "read: !!set {a, b}",
    ],
)
def test_invalid_policy_file(tmp_path: Path, extra: str) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(BASE + extra + "\n")
    with pytest.raises(ConfigError):
        load_config(path)


def test_invalid_encoding(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_bytes(b"public_url: \xff")
    with pytest.raises(ConfigError, match="policy.yaml"):
        load_config(path)


def test_explicit_alias_override(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(
        BASE + "read: &limits {statement_timeout_ms: 10}\n"
        "write: {<<: *limits, statement_timeout_ms: 20}\n"
    )
    assert load_config(path).write.statement_timeout_ms == 20


@pytest.mark.parametrize(
    "url",
    [
        "https://",
        "https:///site",
        "https://service:0",
        "https://service:bad",
        "https://service:70000",
        "https://service:",
        "https://user:pass@service",
        "https://service#fragment",
        "https://service?x=1",
        "https://bad host",
        "https://foo\n.example",
        "https://example\\invalid",
    ],
)
def test_invalid_public_url(url: str) -> None:
    with pytest.raises(ValidationError):
        Config.model_validate({"public_url": url, "upstream": UPSTREAM})


@pytest.mark.parametrize("identity", [{"subject": " "}, {"email": ""}])
def test_blank_identity(identity: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        Config.model_validate(
            {"public_url": "https://pg.example", "upstream": UPSTREAM, "admins": [identity]}
        )


@pytest.mark.parametrize("action", ["suspend", "unsuspend"])
@pytest.mark.parametrize("selector", ["", "  ", "pw_u_alex"])
def test_operator_must_select_exactly_one_person(
    action: str, selector: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "people.yaml"
    path.write_text(
        BASE
        + """people:
  - {role: alex, identity: {subject: a}}
  - {role: pw_u_alex, identity: {subject: b}}
"""
    )
    monkeypatch.setenv("PGWARDEN_CONFIG", str(path))
    monkeypatch.delenv("PGWARDEN_STATE_DSN", raising=False)
    result = CliRunner().invoke(app, ["people", action, selector])
    assert result.exit_code == 1
    assert "PGWARDEN_STATE_DSN" not in result.output
    assert ("ambiguous" if selector.strip() else "empty") in result.output


def test_preflight_is_offline_and_does_not_print_values(tmp_path: Path) -> None:
    path = tmp_path / "pgwarden.yaml"
    path.write_text(BASE)
    runner = CliRunner()
    good = runner.invoke(app, ["check-config", str(path)])
    assert good.exit_code == 0
    assert "configuration valid" in good.output
    path.write_text(BASE + "read: {row_cap: 1, row_cap: 2}")
    bad = runner.invoke(app, ["check-config", str(path)])
    assert bad.exit_code == 1
    assert "duplicate" in bad.output and "line 3" in bad.output
    assert "row_cap: 2" not in bad.output


@pytest.mark.parametrize(
    "extra", ["read: [private-value", "read: {row_cap: private-value}", "read: {true: 42}"]
)
def test_invalid_config_does_not_echo_input(tmp_path: Path, extra: str) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(BASE + extra)
    with pytest.raises(ConfigError) as caught:
        load_config(path)
    assert "private-value" not in str(caught.value)


def test_yaml_expansion_budget(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(BASE + "people: [" + "null," * 100_001 + "]")
    with pytest.raises(ConfigError, match="expanded values"):
        load_config(path)


def test_huge_integer_has_a_config_error(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(BASE + "read: {row_cap: " + "9" * 5000 + "}")
    with pytest.raises(ConfigError):
        load_config(path)
