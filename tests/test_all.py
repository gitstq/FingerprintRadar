"""
Unit tests for FingerprintRadar modules.
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.collector import FingerprintCollector
from src.scorer import RiskScorer
from src.reporter import ReportGenerator
from src.tui import TerminalUI


class TestFingerprintCollector(unittest.TestCase):
    """Test cases for FingerprintCollector."""

    def setUp(self):
        self.collector = FingerprintCollector(timeout=5)

    def test_init(self):
        """Test collector initialization."""
        self.assertIsNotNone(self.collector.user_agent)
        self.assertEqual(self.collector.timeout, 5)
        self.assertIsInstance(self.collector.collected_data, dict)

    def test_detect_browser_chrome(self):
        """Test browser detection for Chrome."""
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36"
        result = self.collector._detect_browser(ua)
        self.assertEqual(result["browser"], "Chrome")
        self.assertEqual(result["version"], "125.0.0.0")

    def test_detect_browser_firefox(self):
        """Test browser detection for Firefox."""
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0"
        result = self.collector._detect_browser(ua)
        self.assertEqual(result["browser"], "Firefox")

    def test_detect_browser_unknown(self):
        """Test browser detection for unknown UA."""
        result = self.collector._detect_browser("UnknownBrowser/1.0")
        self.assertEqual(result["browser"], "Unknown")

    def test_detect_os_windows(self):
        """Test OS detection for Windows."""
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/125.0.0.0"
        result = self.collector._detect_os(ua)
        self.assertEqual(result["os"], "Windows")

    def test_detect_os_macos(self):
        """Test OS detection for macOS."""
        ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/125.0.0.0"
        result = self.collector._detect_os(ua)
        self.assertEqual(result["os"], "macOS")

    def test_detect_os_linux(self):
        """Test OS detection for Linux."""
        ua = "Mozilla/5.0 (X11; Linux x86_64) Chrome/125.0.0.0"
        result = self.collector._detect_os(ua)
        self.assertEqual(result["os"], "Linux")

    def test_classify_risk(self):
        """Test risk classification."""
        self.assertEqual(self.collector._classify_risk(85), "CRITICAL")
        self.assertEqual(self.collector._classify_risk(65), "HIGH")
        self.assertEqual(self.collector._classify_risk(45), "MEDIUM")
        self.assertEqual(self.collector._classify_risk(25), "LOW")
        self.assertEqual(self.collector._classify_risk(10), "MINIMAL")

    def test_generate_cookie_fingerprint(self):
        """Test cookie fingerprint generation."""
        self.collector._generate_cookie_fingerprint()
        self.assertIn("cookie_fingerprint", self.collector.collected_data)
        data = self.collector.collected_data["cookie_fingerprint"]
        self.assertTrue(data["cookie_enabled_estimate"])
        self.assertIn("fingerprint_risk", data)

    def test_generate_screen_fingerprint(self):
        """Test screen fingerprint generation."""
        self.collector._generate_screen_fingerprint()
        self.assertIn("screen_fingerprint", self.collector.collected_data)
        data = self.collector.collected_data["screen_fingerprint"]
        self.assertEqual(data["risk_level"], "low")

    def test_generate_timezone_fingerprint(self):
        """Test timezone fingerprint generation."""
        self.collector._generate_timezone_fingerprint()
        self.assertIn("timezone_fingerprint", self.collector.collected_data)
        data = self.collector.collected_data["timezone_fingerprint"]
        self.assertIn("timezone", data)
        self.assertIn("utc_offset_hours", data)

    def test_generate_language_fingerprint(self):
        """Test language fingerprint generation."""
        self.collector._generate_language_fingerprint()
        self.assertIn("language_fingerprint", self.collector.collected_data)
        data = self.collector.collected_data["language_fingerprint"]
        self.assertIn("primary_language", data)

    def test_generate_hardware_fingerprint(self):
        """Test hardware fingerprint generation."""
        self.collector._generate_hardware_fingerprint()
        self.assertIn("hardware_fingerprint", self.collector.collected_data)
        data = self.collector.collected_data["hardware_fingerprint"]
        self.assertEqual(data["risk_level"], "medium")

    def test_calculate_entropy_score(self):
        """Test entropy score calculation."""
        # Generate all fingerprints first
        self.collector._generate_cookie_fingerprint()
        self.collector._generate_canvas_fingerprint_estimate()
        self.collector._generate_webgl_fingerprint_estimate()
        self.collector._generate_audio_fingerprint_estimate()
        self.collector._generate_font_fingerprint_estimate()
        self.collector._generate_screen_fingerprint()
        self.collector._generate_timezone_fingerprint()
        self.collector._generate_language_fingerprint()
        self.collector._generate_hardware_fingerprint()
        self.collector._calculate_entropy_score()

        self.assertIn("entropy_analysis", self.collector.collected_data)
        entropy = self.collector.collected_data["entropy_analysis"]
        self.assertIn("uniqueness_estimate_pct", entropy)
        self.assertIn("risk_classification", entropy)
        self.assertGreater(entropy["dimensions_analyzed"], 0)


class TestRiskScorer(unittest.TestCase):
    """Test cases for RiskScorer."""

    def setUp(self):
        self.sample_data = {
            "target_url": "https://example.com",
            "collection_timestamp": "2025-01-01T00:00:00Z",
            "http_headers": {
                "security_headers": {
                    "strict-transport-security": "max-age=31536000",
                    "x-content-type-options": "nosniff",
                },
                "tracking_headers": {"x-request-id": "abc"},
            },
            "canvas_fingerprint": {"risk_level": "high"},
            "webgl_fingerprint": {"risk_level": "high"},
            "font_fingerprint": {"risk_level": "medium"},
            "audio_fingerprint": {"risk_level": "medium"},
            "hardware_fingerprint": {"risk_level": "medium"},
            "cookie_fingerprint": {"risk_level": "medium"},
            "tls_fingerprint": {"risk_level": "high"},
            "screen_fingerprint": {"risk_level": "low"},
            "timezone_fingerprint": {"risk_level": "low"},
            "language_fingerprint": {"risk_level": "low"},
            "dns_info": {"risk_level": "low"},
            "network_info": {"risk_level": "low"},
        }
        self.scorer = RiskScorer(self.sample_data)

    def test_calculate_all(self):
        """Test complete score calculation."""
        scores = self.scorer.calculate_all()
        self.assertIn("overall_score", scores)
        self.assertIn("dimension_scores", scores)
        self.assertIn("security_header_score", scores)
        self.assertIn("recommendations", scores)
        self.assertIn("summary", scores)

    def test_dimension_scores(self):
        """Test dimension score calculation."""
        scores = self.scorer.calculate_all()
        dim_scores = scores["dimension_scores"]
        self.assertIn("canvas_fingerprint", dim_scores)
        self.assertIn("score", dim_scores["canvas_fingerprint"])
        self.assertIn("max_score", dim_scores["canvas_fingerprint"])
        self.assertIn("percentage", dim_scores["canvas_fingerprint"])
        self.assertIn("risk_level", dim_scores["canvas_fingerprint"])

    def test_security_header_score(self):
        """Test security header scoring."""
        scores = self.scorer.calculate_all()
        sec = scores["security_header_score"]
        self.assertGreater(sec["score"], 0)
        self.assertIn("grade", sec)
        self.assertIn("found_headers", sec)
        self.assertIn("missing_headers", sec)

    def test_overall_risk_level(self):
        """Test overall risk level determination."""
        scores = self.scorer.calculate_all()
        overall = scores["overall_score"]
        self.assertIn("risk_level", overall)
        self.assertIn(overall["risk_level"], ["CRITICAL", "HIGH", "MODERATE", "LOW", "MINIMAL"])

    def test_recommendations(self):
        """Test recommendation generation."""
        scores = self.scorer.calculate_all()
        recs = scores["recommendations"]
        self.assertGreater(len(recs), 0)
        for rec in recs:
            self.assertIn("priority", rec)
            self.assertIn("category", rec)
            self.assertIn("action", rec)
            self.assertIn("impact", rec)

    def test_security_grade(self):
        """Test security grade assignment."""
        scorer = RiskScorer({})
        self.assertEqual(scorer._security_grade(80, 100), "A")
        self.assertEqual(scorer._security_grade(60, 100), "B")
        self.assertEqual(scorer._security_grade(40, 100), "C")
        self.assertEqual(scorer._security_grade(20, 100), "D")
        self.assertEqual(scorer._security_grade(10, 100), "F")


class TestReportGenerator(unittest.TestCase):
    """Test cases for ReportGenerator."""

    def setUp(self):
        self.fingerprint = {
            "target_url": "https://example.com",
            "collection_timestamp": "2025-01-01T00:00:00Z",
            "canvas_fingerprint": {"risk_level": "high", "canvas_support": True},
            "screen_fingerprint": {"risk_level": "low", "resolution": "1920x1080"},
        }
        self.scores = {
            "overall_score": {"percentage": 65, "risk_level": "HIGH"},
            "overall_risk_level": "HIGH",
            "dimension_scores": {
                "canvas_fingerprint": {"score": 15, "max_score": 15, "percentage": 100, "risk_level": "high"},
                "screen_fingerprint": {"score": 1.5, "max_score": 5, "percentage": 30, "risk_level": "low"},
            },
            "security_header_score": {
                "score": 20, "max_score": 71, "percentage": 28.2,
                "grade": "D", "found_headers": ["hsts"], "missing_headers": ["csp"],
            },
            "tracking_header_count": 1,
            "recommendations": [
                {"priority": "HIGH", "category": "Canvas", "action": "Block canvas", "impact": "15%"},
            ],
            "summary": "High risk detected.",
        }

    def test_generate_json(self):
        """Test JSON report generation."""
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = ReportGenerator(self.fingerprint, self.scores, tmpdir)
            path = reporter.generate_json("test_report.json")

            self.assertTrue(os.path.exists(path))
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertIn("report_metadata", data)
            self.assertIn("fingerprint_data", data)
            self.assertIn("risk_analysis", data)

    def test_generate_html(self):
        """Test HTML report generation."""
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = ReportGenerator(self.fingerprint, self.scores, tmpdir)
            path = reporter.generate_html("test_report.html")

            self.assertTrue(os.path.exists(path))
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
            self.assertIn("<!DOCTYPE html>", content)
            self.assertIn("FingerprintRadar", content)
            self.assertIn("HIGH", content)

    def test_format_dim_name(self):
        """Test dimension name formatting."""
        reporter = ReportGenerator(self.fingerprint, self.scores)
        self.assertEqual(reporter._format_dim_name("canvas_fingerprint"), "Canvas")
        self.assertEqual(reporter._format_dim_name("webgl_fingerprint"), "WebGL")
        self.assertEqual(reporter._format_dim_name("unknown_dim"), "Unknown Dim")


class TestTerminalUI(unittest.TestCase):
    """Test cases for TerminalUI."""

    def test_init(self):
        """Test TUI initialization."""
        tui = TerminalUI(use_color=True)
        # Color may be disabled in non-TTY environments
        self.assertIsInstance(tui.use_color, bool)

    def test_init_no_color(self):
        """Test TUI with color disabled."""
        tui = TerminalUI(use_color=False)
        self.assertFalse(tui.use_color)

    def test_color_method(self):
        """Test color application."""
        tui = TerminalUI(use_color=False)
        result = tui._c("red", "test")
        self.assertEqual(result, "test")

    def test_format_dim_name(self):
        """Test dimension name formatting in TUI."""
        tui = TerminalUI(use_color=False)
        self.assertEqual(tui._format_dim_name("canvas_fingerprint"), "Canvas")
        self.assertEqual(tui._format_dim_name("http_headers"), "HTTP Headers")


if __name__ == "__main__":
    unittest.main()
