#!/usr/bin/env python3
"""
FingerprintRadar - CLI entry point

Lightweight Browser Fingerprint Collection & Privacy Risk Scoring Engine
Zero dependencies, pure Python implementation.
"""

import argparse
import json
import os
import sys
import time

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.collector import FingerprintCollector
from src.scorer import RiskScorer
from src.reporter import ReportGenerator
from src.tui import TerminalUI


def parse_args() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        prog="fingerprint-radar",
        description="🔍 FingerprintRadar - Lightweight Browser Fingerprint & Privacy Risk Scoring Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python cli.py scan https://example.com
  python cli.py scan https://example.com --format json --output ./reports
  python cli.py scan https://example.com --format html --no-color
  python cli.py scan https://example.com --user-agent "Mozilla/5.0..."
  python cli.py batch urls.txt --format json
  python cli.py demo
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan a URL for fingerprint analysis")
    scan_parser.add_argument("url", help="Target URL to analyze")
    scan_parser.add_argument(
        "-f", "--format",
        choices=["json", "html", "both", "terminal"],
        default="terminal",
        help="Output format (default: terminal)",
    )
    scan_parser.add_argument(
        "-o", "--output",
        default=".",
        help="Output directory for reports (default: current directory)",
    )
    scan_parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=10,
        help="Connection timeout in seconds (default: 10)",
    )
    scan_parser.add_argument(
        "-ua", "--user-agent",
        default=None,
        help="Custom User-Agent string",
    )
    scan_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )

    # Batch command
    batch_parser = subparsers.add_parser("batch", help="Scan multiple URLs from a file")
    batch_parser.add_argument("file", help="File containing URLs (one per line)")
    batch_parser.add_argument(
        "-f", "--format",
        choices=["json", "html", "both"],
        default="json",
        help="Output format (default: json)",
    )
    batch_parser.add_argument(
        "-o", "--output",
        default=".",
        help="Output directory for reports (default: current directory)",
    )
    batch_parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=10,
        help="Connection timeout in seconds (default: 10)",
    )

    # Demo command
    demo_parser = subparsers.add_parser("demo", help="Run with demo data (no network required)")
    demo_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )

    # Version
    parser.add_argument("-v", "--version", action="version", version="FingerprintRadar v1.0.0")

    return parser.parse_args()


def run_scan(args: argparse.Namespace) -> None:
    """Run fingerprint scan on a single URL."""
    tui = TerminalUI(use_color=not args.no_color)
    tui.render_banner()

    print(f"  🔎 Scanning: {args.url}")
    print(f"  ⏱️  Timeout: {args.timeout}s")
    print()

    # Collect fingerprints
    collector = FingerprintCollector(
        timeout=args.timeout,
        user_agent=args.user_agent,
    )

    tui.render_progress("Collecting fingerprints...", 1, 3)
    fingerprint_data = collector.collect_all(args.url)

    # Calculate risk scores
    tui.render_progress("Analyzing privacy risks...", 2, 3)
    scorer = RiskScorer(fingerprint_data)
    risk_scores = scorer.calculate_all()

    # Generate output
    tui.render_progress("Generating report...", 3, 3)

    if args.format in ("terminal", "both"):
        tui.render_dashboard(fingerprint_data, risk_scores)

    if args.format in ("json", "both"):
        os.makedirs(args.output, exist_ok=True)
        reporter = ReportGenerator(fingerprint_data, risk_scores, args.output)
        json_path = reporter.generate_json()
        print(f"  📄 JSON report saved: {json_path}")

    if args.format in ("html", "both"):
        os.makedirs(args.output, exist_ok=True)
        reporter = ReportGenerator(fingerprint_data, risk_scores, args.output)
        html_path = reporter.generate_html()
        print(f"  🌐 HTML report saved: {html_path}")


def run_batch(args: argparse.Namespace) -> None:
    """Run fingerprint scan on multiple URLs."""
    if not os.path.exists(args.file):
        print(f"❌ Error: File not found: {args.file}")
        sys.exit(1)

    with open(args.file, "r", encoding="utf-8") as f:
        urls = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    if not urls:
        print("❌ Error: No URLs found in file")
        sys.exit(1)

    print(f"🔍 Batch scanning {len(urls)} URLs...")
    os.makedirs(args.output, exist_ok=True)

    results = []
    for i, url in enumerate(urls, 1):
        print(f"\n  [{i}/{len(urls)}] Scanning: {url}")

        try:
            collector = FingerprintCollector(timeout=args.timeout)
            fingerprint_data = collector.collect_all(url)
            scorer = RiskScorer(fingerprint_data)
            risk_scores = scorer.calculate_all()

            reporter = ReportGenerator(fingerprint_data, risk_scores, args.output)

            if args.format in ("json", "both"):
                path = reporter.generate_json(f"fingerprint_{i}_{int(time.time())}.json")
                print(f"  📄 Saved: {path}")

            if args.format == "html":
                path = reporter.generate_html(f"fingerprint_{i}_{int(time.time())}.html")
                print(f"  🌐 Saved: {path}")

            results.append({
                "url": url,
                "status": "success",
                "risk_level": risk_scores.get("overall_risk_level", "UNKNOWN"),
                "score": risk_scores.get("overall_score", {}).get("percentage", 0),
            })
        except Exception as e:
            print(f"  ❌ Error: {e}")
            results.append({"url": url, "status": "error", "error": str(e)})

    # Summary
    print(f"\n{'=' * 60}")
    print(f"  📊 BATCH SCAN SUMMARY")
    print(f"{'=' * 60}")
    success = sum(1 for r in results if r["status"] == "success")
    failed = len(results) - success
    print(f"  Total: {len(results)} | Success: {success} | Failed: {failed}")
    for r in results:
        status = "✅" if r["status"] == "success" else "❌"
        score = f"{r.get('score', 0)}% ({r.get('risk_level', 'N/A')})" if r["status"] == "success" else r.get("error", "Unknown")
        print(f"  {status} {r['url'][:50]} - {score}")


def run_demo(args: argparse.Namespace) -> None:
    """Run demo with simulated data."""
    tui = TerminalUI(use_color=not args.no_color)
    tui.render_banner()

    # Generate demo data
    demo_data = {
        "target_url": "https://demo.example.com",
        "collection_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "collector_version": "1.0.0",
        "http_headers": {
            "response_headers": {
                "server": "nginx/1.24.0",
                "content-type": "text/html; charset=utf-8",
                "x-powered-by": "Express",
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "x-content-type-options": "nosniff",
                "x-frame-options": "SAMEORIGIN",
                "referrer-policy": "strict-origin-when-cross-origin",
            },
            "server_info": {"server": "nginx/1.24.0", "powered_by": "Express", "x_generator": "Not disclosed"},
            "security_headers": {
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "x-content-type-options": "nosniff",
                "x-frame-options": "SAMEORIGIN",
                "referrer-policy": "strict-origin-when-cross-origin",
            },
            "tracking_headers": {"x-request-id": "abc123"},
            "browser_detection": {"user_agent": "Mozilla/5.0 (Demo)", "browser": "Chrome", "version": "125.0.0.0"},
            "os_detection": {"os": "Windows", "version": "10.0"},
        },
        "tls_fingerprint": {
            "tls_version": "TLSv1.3",
            "cipher_suite": {"name": "TLS_AES_256_GCM_SHA384", "protocol": "TLSv1.3", "bits": 256},
            "certificate_info": {"subject_hash": "a1b2c3d4e5f6", "cert_derived_fingerprint": "f" * 64},
            "ja3_hash_estimate": "d" * 32,
        },
        "dns_info": {
            "hostname": "demo.example.com",
            "ip_addresses": ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
            "dns_resolution_time_ms": 15.23,
            "reverse_dns": "demo.example.com",
        },
        "network_info": {
            "tcp_connection_time_ms": 45.67,
            "tls_handshake_time_ms": 32.11,
            "total_connection_time_ms": 77.78,
            "ip_version": "IPv4",
        },
        "cookie_fingerprint": {
            "cookie_enabled_estimate": True, "third_party_cookie_support": "Unknown",
            "fingerprint_risk": "medium",
        },
        "canvas_fingerprint": {
            "canvas_support": True, "estimated_uniqueness": "High (>90%)",
            "fingerprint_hash": "c" * 16, "risk_level": "high",
        },
        "webgl_fingerprint": {
            "webgl_version": "WebGL 2.0", "vendor_estimate": "Google Inc. (NVIDIA)",
            "renderer_estimate": "ANGLE (NVIDIA GeForce GTX 1060)",
            "fingerprint_hash": "w" * 16, "risk_level": "high",
        },
        "audio_fingerprint": {
            "audio_context_support": True, "sample_rate_estimate": 44100,
            "estimated_uniqueness": "Medium (60-80%)",
            "fingerprint_hash": "a" * 16, "risk_level": "medium",
        },
        "font_fingerprint": {
            "detection_method": "Flash-free font measurement",
            "total_unique_fonts_estimate": 32,
            "fingerprint_hash": "f" * 16, "risk_level": "medium",
        },
        "screen_fingerprint": {
            "screen_resolution_estimate": "1920x1080", "color_depth_estimate": 24,
            "fingerprint_hash": "s" * 16, "risk_level": "low",
        },
        "timezone_fingerprint": {
            "timezone": "CST", "utc_offset_hours": 8.0,
            "fingerprint_hash": "t" * 16, "risk_level": "low",
        },
        "language_fingerprint": {
            "languages_estimate": ["en-US", "en", "zh-CN"],
            "primary_language": "en-US",
            "fingerprint_hash": "l" * 16, "risk_level": "low",
        },
        "hardware_fingerprint": {
            "cpu_cores_estimate": 8, "device_memory_estimate": 8,
            "fingerprint_hash": "h" * 16, "risk_level": "medium",
        },
    }

    scorer = RiskScorer(demo_data)
    risk_scores = scorer.calculate_all()

    tui.render_dashboard(demo_data, risk_scores)


def main() -> None:
    """Main entry point."""
    args = parse_args()

    if args.command == "scan":
        run_scan(args)
    elif args.command == "batch":
        run_batch(args)
    elif args.command == "demo":
        run_demo(args)
    else:
        # Default: show help
        from src import __version__
        print(f"\n🔍 FingerprintRadar v{__version__}")
        print("   Lightweight Browser Fingerprint & Privacy Risk Scoring Engine\n")
        print("Usage: python cli.py <command> [options]\n")
        print("Commands:")
        print("  scan <url>     Scan a URL for fingerprint analysis")
        print("  batch <file>   Scan multiple URLs from a file")
        print("  demo           Run with demo data (no network required)\n")
        print("Run 'python cli.py <command> --help' for detailed options.\n")


if __name__ == "__main__":
    main()
