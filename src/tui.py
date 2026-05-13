"""
Terminal UI module - Beautiful terminal dashboard for fingerprint display.
"""

import os
import sys
import time
from typing import Any, Dict, Optional


class TerminalUI:
    """Renders beautiful terminal UI for fingerprint analysis results."""

    # ANSI color codes
    COLORS = {
        "reset": "\033[0m",
        "bold": "\033[1m",
        "dim": "\033[2m",
        "red": "\033[91m",
        "green": "\033[92m",
        "yellow": "\033[93m",
        "blue": "\033[94m",
        "magenta": "\033[95m",
        "cyan": "\033[96m",
        "white": "\033[97m",
        "bg_red": "\033[41m",
        "bg_green": "\033[42m",
        "bg_yellow": "\033[43m",
        "bg_blue": "\033[44m",
        "bg_magenta": "\033[45m",
        "bg_cyan": "\033[46m",
    }

    RISK_COLORS = {
        "CRITICAL": "red",
        "HIGH": "yellow",
        "MODERATE": "yellow",
        "LOW": "green",
        "MINIMAL": "cyan",
    }

    def __init__(self, use_color: bool = True):
        """Initialize terminal UI."""
        self.use_color = use_color and self._supports_color()

    def _supports_color(self) -> bool:
        """Check if terminal supports color output."""
        if os.environ.get("NO_COLOR"):
            return False
        if not hasattr(sys.stdout, "isatty"):
            return True
        return sys.stdout.isatty()

    def _c(self, color: str, text: str) -> str:
        """Apply color to text."""
        if not self.use_color:
            return text
        code = self.COLORS.get(color, "")
        return f"{code}{text}{self.COLORS['reset']}"

    def _bold(self, text: str) -> str:
        return self._c("bold", text)

    def _dim(self, text: str) -> str:
        return self._c("dim", text)

    def render_dashboard(
        self,
        fingerprint_data: Dict[str, Any],
        risk_scores: Dict[str, Any],
    ) -> None:
        """Render the full terminal dashboard."""
        self._clear_screen()
        self._render_header(fingerprint_data)
        self._render_overall_score(risk_scores)
        self._render_dimension_table(risk_scores)
        self._render_security_headers(risk_scores)
        self._render_top_recommendations(risk_scores)
        self._render_footer()

    def _clear_screen(self) -> None:
        """Clear terminal screen."""
        os.system("cls" if os.name == "nt" else "clear")

    def _render_header(self, data: Dict[str, Any]) -> None:
        """Render dashboard header."""
        url = data.get("target_url", "N/A")
        ts = data.get("collection_timestamp", "N/A")

        print(self._c("cyan", "╔══════════════════════════════════════════════════════════╗"))
        print(self._c("cyan", "║") + self._bold("  🔍 FINGERPRINTRADAR - Privacy Analysis Dashboard") + " " * 17 + self._c("cyan", "║"))
        print(self._c("cyan", "╠══════════════════════════════════════════════════════════╣"))
        print(self._c("cyan", "║") + f"  Target: {self._c('blue', url[:50])}" + " " * max(0, 53 - len(url[:50])) + self._c("cyan", "║"))
        print(self._c("cyan", "║") + f"  Time:   {self._dim(ts)}" + " " * max(0, 53 - len(ts)) + self._c("cyan", "║"))
        print(self._c("cyan", "╚══════════════════════════════════════════════════════════╝"))
        print()

    def _render_overall_score(self, scores: Dict[str, Any]) -> None:
        """Render overall risk score."""
        overall = scores.get("overall_score", {})
        pct = overall.get("percentage", 0)
        risk = overall.get("risk_level", "UNKNOWN")
        color = self.RISK_COLORS.get(risk, "white")

        # Score bar
        bar_width = 50
        filled = int(pct / 100 * bar_width)
        bar = "█" * filled + "░" * (bar_width - filled)

        print(self._bold("  📊 OVERALL PRIVACY RISK SCORE"))
        print(f"  ┌{'─' * 58}┐")
        print(f"  │  {self._c(color, bar)} {self._c(color, str(pct).rjust(5))}%{' ' * 2}│")
        print(f"  │  Risk Level: {self._c('bg_' + color if 'bg_' + color in self.COLORS else color, f' {risk} ')}{' ' * (58 - len(risk) - 14)}│")
        print(f"  └{'─' * 58}┘")
        print(f"  {self._dim(scores.get('summary', ''))}")
        print()

    def _render_dimension_table(self, scores: Dict[str, Any]) -> None:
        """Render dimension risk scores table."""
        print(self._bold("  📋 FINGERPRINT DIMENSION ANALYSIS"))
        print(f"  ┌{'─' * 20}┬{'─' * 8}┬{'─' * 26}┬{'─' * 8}┐")
        print(f"  │ {'Dimension':<18} │ {'Score':>6} │ {'Risk Bar':<24} │ {'Level':>6} │")
        print(f"  ├{'─' * 20}┼{'─' * 8}┼{'─' * 26}┼{'─' * 8}┤")

        dim_scores = scores.get("dimension_scores", {})
        for dim, data in dim_scores.items():
            name = self._format_dim_name(dim)
            score = data.get("score", 0)
            max_s = data.get("max_score", 0)
            pct = data.get("percentage", 0)
            risk = data.get("risk_level", "N/A")
            color = self.RISK_COLORS.get(risk, "white")

            bar_len = 22
            filled = int(pct / 100 * bar_len)
            bar = self._c(color, "█" * filled) + self._dim("░" * (bar_len - filled))

            risk_colored = self._c(color, f"{risk:>6}")
            print(f"  │ {name:<18} │ {score:>5}/{max_s:<2} │ {bar} │ {risk_colored} │")

        print(f"  └{'─' * 20}┴{'─' * 8}┴{'─' * 26}┴{'─' * 8}┘")
        print()

    def _render_security_headers(self, scores: Dict[str, Any]) -> None:
        """Render security header analysis."""
        sec = scores.get("security_header_score", {})
        grade = sec.get("grade", "F")
        pct = sec.get("percentage", 0)

        grade_colors = {"A": "green", "B": "cyan", "C": "yellow", "D": "yellow", "F": "red"}
        gc = grade_colors.get(grade, "red")

        print(self._bold("  🛡️ SECURITY HEADERS ANALYSIS"))
        print(f"  Grade: {self._c('bg_' + gc if 'bg_' + gc in self.COLORS else gc, f' {grade} ')}  ({pct}% coverage)")

        found = sec.get("found_headers", [])
        missing = sec.get("missing_headers", [])

        if found:
            print(f"  {self._c('green', '✓')} Implemented ({len(found)}):")
            for h in found:
                print(f"    {self._c('green', '  ✓')} {h}")

        if missing:
            print(f"  {self._c('red', '✗')} Missing ({len(missing)}):")
            for h in missing[:5]:
                print(f"    {self._c('red', '  ✗')} {h}")
            if len(missing) > 5:
                print(f"    {self._dim(f'  ... and {len(missing) - 5} more')}")
        print()

    def _render_top_recommendations(self, scores: Dict[str, Any]) -> None:
        """Render top privacy recommendations."""
        recs = scores.get("recommendations", [])[:5]
        if not recs:
            return

        print(self._bold("  💡 TOP RECOMMENDATIONS"))
        for i, rec in enumerate(recs, 1):
            priority = rec["priority"]
            pc = self.RISK_COLORS.get(
                {"HIGH": "HIGH", "MEDIUM": "MODERATE", "LOW": "LOW"}.get(priority, "LOW"),
                "white"
            )
            print(f"  {self._c(pc, f'{i}. [{priority}]')} {rec['category']}")
            print(f"     {self._dim(rec['action'][:70])}")
        print()

    def _render_footer(self) -> None:
        """Render dashboard footer."""
        print(self._c("dim", "  ──────────────────────────────────────────────────────────"))
        print(self._c("dim", "  FingerprintRadar v1.0.0 | Zero-dependency fingerprint analysis"))
        print(self._c("dim", "  For educational and privacy awareness purposes only"))
        print()

    def _format_dim_name(self, dim: str) -> str:
        """Format dimension name for display."""
        names = {
            "canvas_fingerprint": "Canvas",
            "webgl_fingerprint": "WebGL",
            "font_fingerprint": "Fonts",
            "audio_fingerprint": "Audio",
            "hardware_fingerprint": "Hardware",
            "cookie_fingerprint": "Cookies",
            "tls_fingerprint": "TLS",
            "http_headers": "HTTP Headers",
            "screen_fingerprint": "Screen",
            "timezone_fingerprint": "Timezone",
            "language_fingerprint": "Language",
            "dns_info": "DNS",
            "network_info": "Network",
        }
        return names.get(dim, dim.replace("_", " ").title())[:18]

    def render_progress(self, message: str, current: int, total: int) -> None:
        """Render a progress indicator."""
        pct = int(current / total * 100) if total > 0 else 0
        bar_width = 30
        filled = int(pct / 100 * bar_width)
        bar = "█" * filled + "░" * (bar_width - filled)
        sys.stdout.write(f"\r  {self._c('cyan', message)} [{self._c('green', bar)}] {pct}%")
        sys.stdout.flush()
        if current == total:
            print()

    def render_banner(self) -> None:
        """Render ASCII art banner."""
        banner = r"""
    ╔═══════════════════════════════════════════════════╗
    ║                                                   ║
    ║   ██████╗ ██████╗ ██████╗ ███████╗                ║
    ║  ██╔════╝██╔═══██╗██╔══██╗██╔════╝                ║
    ║  ██║     ██║   ██║██║  ██║█████╗                  ║
    ║  ██║     ██║   ██║██║  ██║██╔══╝                  ║
    ║  ╚██████╗╚██████╔╝██████╔╝███████╗                ║
    ║   ╚═════╝ ╚═════╝ ╚═════╝ ╚══════╝                ║
    ║                                                   ║
    ║   🔍 Browser Fingerprint & Privacy Risk Engine   ║
    ║   📊 50+ Dimensions | Zero Dependencies           ║
    ║                                                   ║
    ╚═══════════════════════════════════════════════════╝
"""
        print(self._c("cyan", banner))
