import argparse
import urllib.request
import urllib.error
import sys

BANNER = r"""
 _   _ _____ _____ ____     ____                     _ 
| | | |_   _|_   _|  _ \   / ___|_   _  __ _ _ __ __| |
| |_| | | |   | | | |_) | | |  _| | | |/ _` | '__/ _` |
|  _  | | |   | | |  __/  | |_| | |_| | (_| | | | (_| |
|_| |_| |_|   |_| |_|      \____|\__,_|\__,_|_|  \__,_|
                                                       
"""


def retrieve_http_headers(url, timeout=10):
    # HEAD request: we only want the headers, not the response body
    req = urllib.request.Request(url, method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            # normalize names and values to lowercase for consistent lookups
            headers = {k.lower(): v.lower() for k, v in response.headers.items()}
        return headers
    except urllib.error.URLError as e:
        print(f"[ERROR] Could not reach {url}: {e}")
        return None


def check_headers(headers):
    # Content-Security-Policy: restricts which sources scripts/styles can load from
    if "content-security-policy" not in headers:
        print(
            "[MISSING] Content-Security-Policy - site may be vulnerable to XSS and injection attacks"
        )
    # Strict-Transport-Security: forces browsers to use HTTPS on future visits
    if "strict-transport-security" not in headers:
        print(
            "[MISSING] Strict-Transport-Security - site may be vulnerable to MITM / protocol downgrade attacks"
        )
    # X-Frame-Options: controls whether the page can be embedded in a frame
    if "x-frame-options" not in headers:
        print("[MISSING] X-Frame-Options - site may be vulnerable to clickjacking")
    elif headers["x-frame-options"] not in ["deny", "sameorigin"]:
        print(
            f"[WEAK] X-Frame-Options is set to '{headers['x-frame-options']}' - expected DENY or SAMEORIGIN"
        )
    # X-Content-Type-Options: stops the browser from guessing (sniffing) content types
    if "x-content-type-options" not in headers:
        print("[MISSING] X-Content-Type-Options - browser may MIME-sniff responses")
    elif headers["x-content-type-options"] != "nosniff":
        print(
            f"[WEAK] X-Content-Type-Options is set to '{headers['x-content-type-options']}' - expected nosniff"
        )
    # Server: identifies the web server software, useful to an attacker
    if "server" in headers:
        print(
            f"[INFO LEAK] Server header exposes '{headers['server']}' - consider hiding server details"
        )
    # X-Powered-By: reveals the backend framework/language behind the site
    if "x-powered-by" in headers:
        print(
            f"[INFO LEAK] X-Powered-By header exposes '{headers['x-powered-by']}' - consider removing it"
        )
    # Access-Control-Allow-Origin: defines which origins may read cross-origin responses
    if headers.get("access-control-allow-origin") == "*":
        print(
            "[REVIEW] Access-Control-Allow-Origin is '*' - open CORS, may be intentional"
        )
    # Cache-Control: dictates how responses are cached by browsers and proxies
    if "cache-control" not in headers:
        print(
            "[REVIEW] Cache-Control is not set - review depending on the content sensitivity"
        )


def main():
    parser = argparse.ArgumentParser(
        description="HTTP Guard - scan a URL for missing or weak security headers"
    )
    parser.add_argument("url", help="the target URL to scan (e.g. http://example.com)")
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=10,
        help="request timeout in seconds (default: 10)",
    )
    args = parser.parse_args()

    print(BANNER)
    print(f"Scanning: {args.url}\n")

    headers = retrieve_http_headers(args.url, args.timeout)

    if headers is None:
        sys.exit(1)

    check_headers(headers)


if __name__ == "__main__":
    main()
