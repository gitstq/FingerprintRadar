"""
Report generator module - Generates JSON and HTML reports from fingerprint analysis.
"""

import html as html_module
import json
import os
import time
from typing import Any, Dict, Optional


class ReportGenerator:
    """Generates formatted reports from fingerprint and risk analysis data."""

    def __init__(
        self,
        fingerprint_data: Dict[str, Any],
        risk_scores: Dict[str, Any],
        output_dir: str = ".",
    ):
        """Initialize report generator with analysis data."""
        self.fingerprint = fingerprint_data
        self.scores = risk_scores
        self.output_dir = output_dir
        self.timestamp = time.strftime("%Y%m%d_%H%M%S")

    def generate_json(self, filename: Optional[str] = None) -> str:
        """Generate JSON report file."""
        if not filename:
            filename = f"fingerprint_report_{self.timestamp}.json"

        filepath = os.path.join(self.output_dir, filename)

        report = {
            "report_metadata": {
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "generator": "FingerprintRadar v1.0.0",
                "format_version": "1.0",
            },
            "target": {
                "url": self.fingerprint.get("target_url", "Unknown"),
                "collection_timestamp": self.fingerprint.get("collection_timestamp", "Unknown"),
            },
            "fingerprint_data": self.fingerprint,
            "risk_analysis": self.scores,
        }

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False, default=str)

        return filepath

    def generate_html(self, filename: Optional[str] = None) -> str:
        """Generate HTML report file."""
        if not filename:
            filename = f"fingerprint_report_{self.timestamp}.html"

        filepath = os.path.join(self.output_dir, filename)
        html_content = self._build_html()

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_content)

        return filepath

    def _build_html(self) -> str:
        """Build complete HTML report."""
        overall = self.scores.get("overall_score", {})
        risk_level = overall.get("risk_level", "UNKNOWN")
        pct = overall.get("percentage", 0)

        risk_colors = {
            "CRITICAL": "#e74c3c",
            "HIGH": "#e67e22",
            "MODERATE": "#f1c40f",
            "LOW": "#2ecc71",
            "MINIMAL": "#3498db",
        }

        color = risk_colors.get(risk_level, "#95a5a6")

        # Build dimension score rows
        dim_rows = ""
        for dim, data in self.scores.get("dimension_scores", {}).items():
            dim_color = risk_colors.get(data.get("risk_level", "MEDIUM"), "#95a5a6")
            dim_rows += f"""
            <tr>
                <td>{self._format_dim_name(dim)}</td>
                <td>{data.get('score', 0)}/{data.get('max_score', 0)}</td>
                <td>
                    <div class="progress-bar">
                        <div class="progress-fill" style="width:{data.get('percentage', 0)}%;background:{dim_color}"></div>
                    </div>
                </td>
                <td><span class="badge" style="background:{dim_color}">{data.get('risk_level', 'N/A')}</span></td>
            </tr>"""

        # Build security header rows
        sec_score = self.scores.get("security_header_score", {})
        found_rows = ""
        for h in sec_score.get("found_headers", []):
            found_rows += f'<li class="found">{html_module.escape(h)}</li>'
        missing_rows = ""
        for h in sec_score.get("missing_headers", []):
            missing_rows += f'<li class="missing">{html_module.escape(h)}</li>'

        # Build recommendations
        rec_items = ""
        for rec in self.scores.get("recommendations", []):
            priority_color = risk_colors.get(
                {"HIGH": "HIGH", "MEDIUM": "MODERATE", "LOW": "LOW"}.get(rec["priority"], "LOW"),
                "#95a5a6"
            )
            rec_items += f"""
            <div class="rec-item">
                <span class="badge" style="background:{priority_color}">{rec['priority']}</span>
                <strong>{html_module.escape(rec['category'])}</strong>
                <p>{html_module.escape(rec['action'])}</p>
                <small>Impact: {html_module.escape(rec['impact'])}</small>
            </div>"""

        # Build fingerprint detail sections
        fp_sections = self._build_fingerprint_sections()

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>FingerprintRadar - Privacy Analysis Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #0d1117; color: #c9d1d9; line-height: 1.6;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        header {{
            text-align: center; padding: 40px 20px;
            background: linear-gradient(135deg, #161b22 0%, #1a1e2e 100%);
            border-radius: 12px; margin-bottom: 30px;
        }}
        header h1 {{
            font-size: 2.5em; color: #58a6ff; margin-bottom: 10px;
        }}
        header .subtitle {{ color: #8b949e; font-size: 1.1em; }}
        .target-info {{
            background: #161b22; padding: 15px 20px; border-radius: 8px;
            margin-bottom: 20px; border-left: 4px solid #58a6ff;
        }}
        .target-info code {{ color: #79c0ff; }}
        .score-card {{
            background: #161b22; border-radius: 12px; padding: 30px;
            text-align: center; margin-bottom: 30px;
            border: 2px solid {color};
        }}
        .score-circle {{
            width: 150px; height: 150px; border-radius: 50%;
            background: conic-gradient({color} {pct * 3.6}deg, #21262d 0deg);
            display: flex; align-items: center; justify-content: center;
            margin: 0 auto 20px;
        }}
        .score-circle-inner {{
            width: 120px; height: 120px; border-radius: 50%;
            background: #161b22; display: flex; align-items: center;
            justify-content: center; font-size: 2em; font-weight: bold; color: {color};
        }}
        .risk-badge {{
            display: inline-block; padding: 8px 24px; border-radius: 20px;
            background: {color}; color: white; font-weight: bold;
            font-size: 1.2em; margin-top: 10px;
        }}
        .summary {{ color: #8b949e; margin-top: 15px; font-size: 1.05em; }}
        .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 30px; }}
        .card {{
            background: #161b22; border-radius: 12px; padding: 20px;
        }}
        .card h2 {{
            color: #58a6ff; margin-bottom: 15px; font-size: 1.3em;
            padding-bottom: 10px; border-bottom: 1px solid #21262d;
        }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #21262d; }}
        th {{ color: #8b949e; font-weight: 600; font-size: 0.9em; text-transform: uppercase; }}
        .progress-bar {{
            width: 100%; height: 8px; background: #21262d; border-radius: 4px; overflow: hidden;
        }}
        .progress-fill {{ height: 100%; border-radius: 4px; transition: width 0.3s; }}
        .badge {{
            display: inline-block; padding: 3px 10px; border-radius: 12px;
            font-size: 0.8em; font-weight: 600; color: white;
        }}
        .found {{ color: #3fb950; }}
        .found::before {{ content: "✓ "; }}
        .missing {{ color: #f85149; }}
        .missing::before {{ content: "✗ "; }}
        .rec-item {{
            background: #21262d; border-radius: 8px; padding: 15px;
            margin-bottom: 10px; border-left: 3px solid #58a6ff;
        }}
        .rec-item p {{ margin: 8px 0 4px; color: #c9d1d9; }}
        .rec-item small {{ color: #8b949e; }}
        .fp-section {{
            background: #161b22; border-radius: 12px; padding: 20px; margin-bottom: 15px;
        }}
        .fp-section h3 {{ color: #58a6ff; margin-bottom: 10px; }}
        .fp-detail {{ display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }}
        .fp-detail dt {{ color: #8b949e; font-size: 0.9em; }}
        .fp-detail dd {{ color: #c9d1d9; font-family: monospace; font-size: 0.9em; }}
        .security-grade {{
            font-size: 3em; font-weight: bold; text-align: center; margin: 10px 0;
        }}
        footer {{
            text-align: center; padding: 20px; color: #484f58; font-size: 0.9em;
            border-top: 1px solid #21262d; margin-top: 30px;
        }}
        @media (max-width: 768px) {{
            .grid {{ grid-template-columns: 1fr; }}
            .fp-detail {{ grid-template-columns: 1fr; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🔍 FingerprintRadar</h1>
            <p class="subtitle">Browser Fingerprint & Privacy Risk Analysis Report</p>
        </header>

        <div class="target-info">
            <strong>Target:</strong> <code>{html_module.escape(self.fingerprint.get('target_url', 'N/A'))}</code><br>
            <strong>Collected:</strong> {html_module.escape(self.fingerprint.get('collection_timestamp', 'N/A'))}<br>
            <strong>Report Generated:</strong> {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}
        </div>

        <div class="score-card">
            <div class="score-circle">
                <div class="score-circle-inner">{pct}%</div>
            </div>
            <div class="risk-badge">{risk_level}</div>
            <p class="summary">{html_module.escape(self.scores.get('summary', 'No summary available.'))}</p>
        </div>

        <div class="grid">
            <div class="card">
                <h2>📊 Dimension Risk Scores</h2>
                <table>
                    <thead>
                        <tr><th>Dimension</th><th>Score</th><th>Risk</th><th>Level</th></tr>
                    </thead>
                    <tbody>{dim_rows}</tbody>
                </table>
            </div>

            <div class="card">
                <h2>🛡️ Security Headers</h2>
                <div class="security-grade" style="color:{risk_colors.get(sec_score.get('grade', 'F'), '#f85149')}">
                    {sec_score.get('grade', 'F')}
                </div>
                <p style="text-align:center;color:#8b949e;margin-bottom:15px;">
                    {sec_score.get('score', 0)}/{sec_score.get('max_score', 0)} points
                    ({sec_score.get('percentage', 0)}%)
                </p>
                <h4 style="color:#3fb950;margin-bottom:8px;">Implemented</h4>
                <ul style="margin-left:20px;margin-bottom:15px;">{found_rows if found_rows else '<li style="color:#8b949e;">None detected</li>'}</ul>
                <h4 style="color:#f85149;margin-bottom:8px;">Missing</h4>
                <ul style="margin-left:20px;">{missing_rows if missing_rows else '<li style="color:#3fb950;">All headers present!</li>'}</ul>
            </div>
        </div>

        <div class="card" style="margin-bottom:30px;">
            <h2>💡 Privacy Recommendations</h2>
            {rec_items}
        </div>

        <div class="card">
            <h2>🔎 Fingerprint Details</h2>
            {fp_sections}
        </div>

        <footer>
            <p>Generated by <strong>FingerprintRadar v1.0.0</strong> | Zero-dependency browser fingerprint analysis engine</p>
            <p>This report is for educational and privacy awareness purposes only.</p>
        </footer>
    </div>
</body>
</html>"""
        return html

    def _build_fingerprint_sections(self) -> str:
        """Build HTML sections for fingerprint details."""
        sections = ""
        display_order = [
            ("http_headers", "🌐 HTTP Headers & Server Info"),
            ("tls_fingerprint", "🔒 TLS Fingerprint"),
            ("dns_info", "📡 DNS Information"),
            ("network_info", "⚡ Network Performance"),
            ("canvas_fingerprint", "🎨 Canvas Fingerprint"),
            ("webgl_fingerprint", "🎮 WebGL Fingerprint"),
            ("audio_fingerprint", "🔊 Audio Fingerprint"),
            ("font_fingerprint", "🔤 Font Fingerprint"),
            ("screen_fingerprint", "🖥️ Screen Fingerprint"),
            ("timezone_fingerprint", "🕐 Timezone Fingerprint"),
            ("language_fingerprint", "🌍 Language Fingerprint"),
            ("hardware_fingerprint", "⚙️ Hardware Fingerprint"),
            ("cookie_fingerprint", "🍪 Cookie Fingerprint"),
            ("entropy_analysis", "📊 Entropy Analysis"),
        ]

        for key, title in display_order:
            data = self.fingerprint.get(key, {})
            if not data:
                continue

            items = ""
            for k, v in data.items():
                if k == "error":
                    items += f"<dt>Error</dt><dd style='color:#f85149'>{html_module.escape(str(v))}</dd>"
                elif isinstance(v, dict):
                    for sk, sv in v.items():
                        items += f"<dt>{html_module.escape(str(sk))}</dt><dd>{html_module.escape(str(sv))}</dd>"
                elif isinstance(v, list):
                    items += f"<dt>{html_module.escape(str(k))}</dt><dd>{html_module.escape(', '.join(str(i) for i in v))}</dd>"
                else:
                    items += f"<dt>{html_module.escape(str(k))}</dt><dd>{html_module.escape(str(v))}</dd>"

            if items:
                sections += f"""
                <div class="fp-section">
                    <h3>{title}</h3>
                    <dl class="fp-detail">{items}</dl>
                </div>"""

        return sections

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
        return names.get(dim, dim.replace("_", " ").title())

    def print_summary(self) -> None:
        """Print a summary to terminal."""
        overall = self.scores.get("overall_score", {})
        print("\n" + "=" * 60)
        print("  🔍 FINGERPRINTRADAR - PRIVACY ANALYSIS SUMMARY")
        print("=" * 60)
        print(f"\n  Target: {self.fingerprint.get('target_url', 'N/A')}")
        print(f"  Overall Risk Score: {overall.get('percentage', 0)}%")
        print(f"  Risk Level: {overall.get('risk_level', 'UNKNOWN')}")
        print(f"  Security Header Grade: {self.scores.get('security_header_score', {}).get('grade', 'N/A')}")
        print(f"\n  {self.scores.get('summary', '')}")
        print("\n  📊 Dimension Scores:")
        for dim, data in self.scores.get("dimension_scores", {}).items():
            bar_len = int(data.get("percentage", 0) / 5)
            bar = "█" * bar_len + "░" * (20 - bar_len)
            print(f"    {self._format_dim_name(dim):20s} [{bar}] {data.get('percentage', 0):5.1f}%  {data.get('risk_level', 'N/A')}")
        print("\n  💡 Top Recommendations:")
        for rec in self.scores.get("recommendations", [])[:5]:
            print(f"    [{rec['priority']}] {rec['category']}: {rec['action'][:60]}...")
        print("\n" + "=" * 60)
