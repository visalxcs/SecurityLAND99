from pathlib import Path

from typer.testing import CliRunner

from vaultkeep.cli import app

runner = CliRunner()


def test_cli_full_workflow(tmp_path: Path) -> None:
    vault_file = tmp_path / "test_vault.db"
    mp = "MasterSecurityKey!2026"

    init_res = runner.invoke(
        app,
        ["init", "--vault", str(vault_file), "--master-password", mp],
    )
    assert init_res.exit_code == 0
    assert "Vault initialized" in init_res.stdout

    add_res = runner.invoke(
        app,
        [
            "add",
            "github",
            "--username",
            "visal",
            "--password",
            "weak",
            "--vault",
            str(vault_file),
            "--master-password",
            mp,
        ],
    )
    assert add_res.exit_code == 0

    list_res = runner.invoke(
        app,
        ["list", "--vault", str(vault_file), "--master-password", mp],
    )
    assert list_res.exit_code == 0
    assert "github" in list_res.stdout
    assert "weak" not in list_res.stdout

    get_masked = runner.invoke(
        app,
        ["get", "github", "--vault", str(vault_file), "--master-password", mp],
    )
    assert get_masked.exit_code == 0
    assert "weak" not in get_masked.stdout

    get_shown = runner.invoke(
        app,
        ["get", "github", "--show", "--vault", str(vault_file), "--master-password", mp],
    )
    assert get_shown.exit_code == 0
    assert "weak" in get_shown.stdout

    audit_res = runner.invoke(
        app,
        ["audit", "--vault", str(vault_file), "--master-password", mp],
    )
    assert audit_res.exit_code == 0
    assert "Weak" in audit_res.stdout

    del_res = runner.invoke(
        app,
        ["delete", "github", "--vault", str(vault_file), "--master-password", mp],
    )
    assert del_res.exit_code == 0


def test_cli_generate_command() -> None:
    res = runner.invoke(app, ["generate", "--length", "18"])
    assert res.exit_code == 0
    assert "Strength:" in res.stdout
