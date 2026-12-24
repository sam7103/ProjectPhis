"""Command-line entry point for the phishing link detector."""

from . import api_checker, database, domain_info, rules, scorer, ui
from .extractor import extract_links


def analyze_url(url: str) -> dict:
    """Analyze text without opening or visiting any link."""
    rule_result = rules.analyze_url(url)
    if not rule_result["valid"]:
        return {
            "score": 40,
            "label": "Suspicious",
            "reasons": rule_result["reasons"],
            "api_status": "not_checked",
        }

    api_result = api_checker.check_url(url)
    domain = domain_info.get_domain(url)
    age = domain_info.get_domain_age_days(domain)
    ssl = domain_info.check_ssl(domain)
    ssl["checked"] = True
    domain_result = {"age": age, "ssl": ssl}
    result = scorer.score_url(rule_result, api_result, domain_result, url)
    result["api_status"] = api_result["status"]
    if api_result["status"] == "no_match":
        result["reasons"].append(
            "Google Safe Browsing found no listed threat (this is not proof the URL is safe)."
        )
    elif api_result["status"] != "threat_found":
        result["reasons"].append(api_result["message"])
    return result


def cli() -> None:
    print("Beginner-friendly Phishing Link Detector")
    print("Paste a URL or message. Links are analyzed as text and are not opened.")

    while True:
        ui.print_menu()
        choice = input("Choose 1-5: ").strip()

        if choice == "1":
            text = input("Enter a URL or message: ").strip()
            links = extract_links(text)
            if not links and text:
                links = [text]
            if not links:
                print("No URL or message text was provided.")
                continue

            for url in links:
                print(f"\nChecking text of: {url}")
                result = analyze_url(url)
                ui.print_result(result)
                database.save_scan(
                    url,
                    result["score"],
                    result["label"],
                    result["reasons"],
                    result.get("api_status", "not_checked"),
                )

        elif choice == "2":
            ui.print_history(database.get_history())
        elif choice == "3":
            database.clear_history()
            print("Scan history cleared.")
        elif choice == "4":
            url = input("Enter the phishing link to report: ").strip()
            if url:
                database.report_url(url)
                print("Report saved locally.")
            else:
                print("A link is required.")
        elif choice == "5":
            print("Goodbye.")
            break
        else:
            print("Please choose 1, 2, 3, 4, or 5.")


if __name__ == "__main__":
    cli()
