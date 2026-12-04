import os
from collections import Counter
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from vaultkeep.crypto import analyze_password_strength, generate_password
from vaultkeep.storage import (
    EntryNotFoundError,
    InvalidMasterPasswordError,
    VaultError,
    VaultStorage,
)

app = typer.Typer(
    name="vaultkeep",
    help="Zero-knowledge encrypted password vault CLI (Argon2id + AES-256-GCM).",
    no_args_is_help=True,
)
console = Console()


def _resolve_vault(vault_path: Path | None) -> VaultStorage:
    if vault_path is not None:
        return VaultStorage(vault_path)
    env_path = os.environ.get("VAULTKEEP_PATH")
    if env_path:
        return VaultStorage(Path(env_path))
    return VaultStorage(Path.home() / ".vaultkeep" / "vault.db")


def _prompt_master_password(master_password: str | None) -> str:
    if master_password is not None:
        return master_password
    return typer.prompt("Master password", hide_input=True)


@app.command()
def init(
    vault: Path | None = typer.Option(None, "--vault", help="Path to the vault database."),
    master_password: str | None = typer.Option(
        None, "--master-password", help="Master password (prompts securely if omitted)."
    ),
) -> None:
    """Initialize a new encrypted password vault."""
    storage = _resolve_vault(vault)
    password = (
        master_password
        if master_password is not None
        else typer.prompt("Create master password", hide_input=True, confirmation_prompt=True)
    )
    strength = analyze_password_strength(password)
    if strength.entropy_bits < 40:
        console.print(
            f"[yellow]Warning:[/yellow] Master password strength is {strength.score_label} "
            f"({strength.entropy_bits} bits)."
        )
    try:
        storage.initialize(password)
    except VaultError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[green]Vault initialized at[/green] {storage.db_path}")


@app.command()
def add(
    service: str = typer.Argument(..., help="Service or website name (e.g. github)."),
    username: str = typer.Option(..., "--username", "-u", prompt=True, help="Account username."),
    password: str | None = typer.Option(
        None, "--password", "-p", help="Account password (prompts if omitted)."
    ),
    generate: bool = typer.Option(
        False, "--generate", "-g", help="Generate a secure random password automatically."
    ),
    notes: str = typer.Option("", "--notes", "-n", help="Optional encrypted notes."),
    vault: Path | None = typer.Option(None, "--vault", help="Path to the vault database."),
    master_password: str | None = typer.Option(None, "--master-password", hidden=True),
) -> None:
    """Add or update an encrypted credential entry."""
    storage = _resolve_vault(vault)
    mp = _prompt_master_password(master_password)

    try:
        key = storage.unlock(mp)
    except (VaultError, InvalidMasterPasswordError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if generate:
        secret = generate_password()
        console.print(f"[cyan]Generated password:[/cyan] {secret}")
    elif password is not None:
        secret = password
    else:
        secret = typer.prompt("Account password", hide_input=True)

    storage.save_entry(key, service=service, username=username, password=secret, notes=notes)
    console.print(f"[green]Saved entry for[/green] '{service.strip().lower()}'.")


@app.command()
def get(
    service: str = typer.Argument(..., help="Service name to retrieve."),
    show: bool = typer.Option(False, "--show", "-s", help="Reveal password in terminal output."),
    vault: Path | None = typer.Option(None, "--vault", help="Path to the vault database."),
    master_password: str | None = typer.Option(None, "--master-password", hidden=True),
) -> None:
    """Retrieve a decrypted credential entry."""
    storage = _resolve_vault(vault)
    mp = _prompt_master_password(master_password)

    try:
        key = storage.unlock(mp)
        entry = storage.get_entry(key, service)
    except (VaultError, InvalidMasterPasswordError, EntryNotFoundError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    displayed_pw = entry.password if show else "*" * min(len(entry.password), 16)
    table = Table(title=f"Credential: {entry.service}")
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")
    table.add_row("Username", entry.username)
    table.add_row("Password", displayed_pw)
    if entry.notes:
        table.add_row("Notes", entry.notes)
    table.add_row("Updated", entry.updated_at)
    console.print(table)


@app.command("list")
def list_entries(
    vault: Path | None = typer.Option(None, "--vault", help="Path to the vault database."),
    master_password: str | None = typer.Option(None, "--master-password", hidden=True),
) -> None:
    """List all stored services and usernames (passwords stay hidden)."""
    storage = _resolve_vault(vault)
    mp = _prompt_master_password(master_password)

    try:
        key = storage.unlock(mp)
        entries = storage.list_entries(key)
    except (VaultError, InvalidMasterPasswordError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if not entries:
        console.print("[yellow]Vault is empty.[/yellow]")
        return

    table = Table(title=f"Stored Credentials ({len(entries)})")
    table.add_column("Service", style="bold cyan")
    table.add_column("Username")
    table.add_column("Updated At")
    for entry in entries:
        table.add_row(entry.service, entry.username, entry.updated_at)
    console.print(table)


@app.command()
def delete(
    service: str = typer.Argument(..., help="Service name to delete."),
    vault: Path | None = typer.Option(None, "--vault", help="Path to the vault database."),
    master_password: str | None = typer.Option(None, "--master-password", hidden=True),
) -> None:
    """Delete a credential entry from the vault."""
    storage = _resolve_vault(vault)
    mp = _prompt_master_password(master_password)

    try:
        storage.unlock(mp)
        storage.delete_entry(service)
    except (VaultError, InvalidMasterPasswordError, EntryNotFoundError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[green]Deleted entry[/green] '{service.strip().lower()}'.")


@app.command()
def generate(
    length: int = typer.Option(20, "--length", "-l", min=8, max=128, help="Password length."),
    no_symbols: bool = typer.Option(False, "--no-symbols", help="Exclude special symbols."),
) -> None:
    """Generate a cryptographically random password and show its entropy."""
    pw = generate_password(length=length, use_symbols=not no_symbols)
    strength = analyze_password_strength(pw)
    console.print(f"[bold green]{pw}[/bold green]")
    console.print(f"Strength: [cyan]{strength.score_label}[/cyan] ({strength.entropy_bits} bits)")


@app.command()
def audit(
    vault: Path | None = typer.Option(None, "--vault", help="Path to the vault database."),
    master_password: str | None = typer.Option(None, "--master-password", hidden=True),
) -> None:
    """Audit all stored passwords for weak entropy and password reuse."""
    storage = _resolve_vault(vault)
    mp = _prompt_master_password(master_password)

    try:
        key = storage.unlock(mp)
        entries = storage.list_entries(key)
    except (VaultError, InvalidMasterPasswordError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if not entries:
        console.print("[yellow]No entries to audit.[/yellow]")
        return

    password_counts = Counter(entry.password for entry in entries)
    table = Table(title="Vault Security Audit")
    table.add_column("Service", style="bold cyan")
    table.add_column("Strength")
    table.add_column("Entropy (bits)")
    table.add_column("Issues")

    weak_or_reused = 0
    for entry in entries:
        strength = analyze_password_strength(entry.password)
        issues = list(strength.feedback)
        if password_counts[entry.password] > 1:
            issues.append("Reused across multiple services")
        if issues:
            weak_or_reused += 1

        issue_text = ", ".join(issues) if issues else "[green]None[/green]"
        table.add_row(
            entry.service,
            strength.score_label,
            str(strength.entropy_bits),
            issue_text,
        )

    console.print(table)
    if weak_or_reused > 0:
        console.print(f"[yellow]Found {weak_or_reused} entry(ies) needing attention.[/yellow]")
    else:
        console.print("[green]All entries passed security audit.[/green]")
