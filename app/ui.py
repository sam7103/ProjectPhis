"""Command-line interface helpers."""

import os
from typing import Dict


def color_label(label: str) -> str:
    """Return a simple ANSI-colored label when the terminal supports it."""
    if os.name == "nt":
        return label
    colors = {"Safe": "\033[92m", "Suspicious": "\033[93m", "Dangerous": "\033[91m"}
    return f"{colors.get(label, '')}{label}\033[0m"


def print_result(result: Dict[str, object]) -> None:
    print("\n--- Scan result ---")
    print(f"Score: {result['score']}/100")
    print(f"Risk:  {color_label(str(result['label']))}")
    print("Reasons:")
    reasons = result.get("reasons", [])
    if reasons:
        for reason in reasons:
            print(f"- {reason}")
    else:
        print("- No warning signs were found.")
    print("------------------")


def print_menu() -> None:
    print("\n1) Scan a link")
    print("2) View history")
    print("3) Clear history")
    print("4) Report a link")
    print("5) Exit")


def print_history(history) -> None:
    if not history:
        print("No scan history.")
        return
    for row in history:
        print(
            f"[{row['scanned_at']}] Hash={row['url_hash'][:16]}... "
            f"Score={row['score']} Label={row['label']}"
        )
