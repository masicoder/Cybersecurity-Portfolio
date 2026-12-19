
import argparse
import json
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
from urllib.parse import urlparse

SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS",
    "Content-Security-Policy": "CSP",
    "X-Content-Type-Options": "Content-Type Protection",
    "X-Frame-Options": "Clickjacking Protection",
    "Referrer-Policy": "Referrer Policy",
    "Permissions-Policy": "Browser Permissions",
}


def analyze_headers(url):
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Please enter a valid HTTP or HTTPS URL.")

    request = Request(
        url,
        headers={"User-Agent": "HeaderHunter/1.0"}
    )

    with urlopen(request, timeout=10) as response:
        headers = response.headers
        results = {}

        print("\n========== HEADER HUNTER ==========")
        print(f"Target: {url}\n")

        for header, description in SECURITY_HEADERS.items():
            present = header in headers
            results[header] = {
                "present": present,
                "description": description
            }

            status = "[+] PRESENT" if present else "[-] MISSING"
            print(f"{status} | {description}")

        print("\n========== ANALYSIS ==========")
        print(f"HTTP Status: {response.status}")
        print(f"HTTPS: {'Enabled' if parsed.scheme == 'https' else 'Disabled'}")

        return results


def main():
    parser = argparse.ArgumentParser(
        description="HeaderHunter - HTTP Security Header Analyzer"
    )
    parser.add_argument("url", help="Authorized website URL")
    parser.add_argument("--json", help="Save results as JSON")

    args = parser.parse_args()

    try:
        results = analyze_headers(args.url)

        if args.json:
            with open(args.json, "w", encoding="utf-8") as file:
                json.dump(results, file, indent=4)

            print(f"\nReport saved: {args.json}")

    except (ValueError, URLError, HTTPError, TimeoutError) as error:
        print(f"\nError: {error}")


if __name__ == "__main__":
    main()
