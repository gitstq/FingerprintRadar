"""
Privacy risk scoring engine - Analyzes collected fingerprint data
and generates comprehensive privacy risk scores.
"""

import hashlib
import time
from typing import Any, Dict, List, Optional


class RiskScorer:
    """Analyzes fingerprint data and calculates privacy risk scores."""

    # Risk weights for different fingerprint dimensions
    DIMENSION_WEIGHTS = {
        "canvas_fingerprint": 15,
        "webgl_fingerprint": 12,
        "font_fingerprint": 10,
        "audio_fingerprint": 8,
        "hardware_fingerprint": 8,
        "cookie_fingerprint": 10,
        "tls_fingerprint": 10,
        "http_headers": 8,
        "screen_fingerprint": 5,
        "timezone_fingerprint": 4,
        "language_fingerprint": 4,
        "dns_info": 3,
        "network_info": 3,
    }

    # Risk level multipliers
    RISK_MULTIPLIERS = {
        "high": 1.0,
        "medium": 0.6,
        "low": 0.3,
    }

    # Security header scores
    SECURITY_HEADER_SCORES = {
        "content-security-policy": 15,
        "strict-transport-security": 12,
        "x-content-type-options": 8,
        "x-frame-options": 8,
        "referrer-policy": 8,
        "permissions-policy": 10,
        "dnt": 5,
        "sec-gpc": 5,
    }

    def __init__(self, fingerprint_data: Dict[str, Any]):
        """Initialize scorer with collected fingerprint data."""
        self.data = fingerprint_data
        self.scores: Dict[str, Any] = {}

    def calculate_all(self) -> Dict[str, Any]:
        """Calculate all risk scores and generate comprehensive report."""
        self.scores = {
            "overall_score": 0,
            "overall_risk_level": "UNKNOWN",
            "dimension_scores": {},
            "security_header_score": 0,
            "tracking_header_count": 0,
            "recommendations": [],
            "summary": "",
        }

        self._calculate_dimension_scores()
        self._calculate_security_score()
        self._calculate_tracking_score()
        self._calculate_overall_score()
        self._generate_recommendations()
        self._generate_summary()

        return self.scores

    def _calculate_dimension_scores(self) -> None:
        """Calculate risk scores for each fingerprint dimension."""
        for dim, weight in self.DIMENSION_WEIGHTS.items():
            dim_data = self.data.get(dim, {})
            risk_level = dim_data.get("risk_level", "medium")
            multiplier = self.RISK_MULTIPLIERS.get(risk_level, 0.6)

            score = round(weight * multiplier, 1)
            max_score = weight

            self.scores["dimension_scores"][dim] = {
                "score": score,
                "max_score": max_score,
                "percentage": round((score / max_score) * 100, 1) if max_score > 0 else 0,
                "risk_level": risk_level,
                "weight": weight,
            }

    def _calculate_security_score(self) -> None:
        """Calculate security header implementation score."""
        headers_data = self.data.get("http_headers", {})
        security_headers = headers_data.get("security_headers", {})

        total_score = 0
        max_score = sum(self.SECURITY_HEADER_SCORES.values())
        found_headers = []

        for header, score in self.SECURITY_HEADER_SCORES.items():
            if header.lower() in {k.lower() for k in security_headers}:
                total_score += score
                found_headers.append(header)

        missing_headers = [
            h for h in self.SECURITY_HEADER_SCORES if h not in found_headers
        ]

        self.scores["security_header_score"] = {
            "score": total_score,
            "max_score": max_score,
            "percentage": round((total_score / max_score) * 100, 1) if max_score > 0 else 0,
            "found_headers": found_headers,
            "missing_headers": missing_headers,
            "grade": self._security_grade(total_score, max_score),
        }

    def _security_grade(self, score: int, max_score: int) -> str:
        """Assign letter grade for security headers."""
        pct = (score / max_score * 100) if max_score > 0 else 0
        if pct >= 80:
            return "A"
        elif pct >= 60:
            return "B"
        elif pct >= 40:
            return "C"
        elif pct >= 20:
            return "D"
        return "F"

    def _calculate_tracking_score(self) -> None:
        """Count tracking-related headers detected."""
        headers_data = self.data.get("http_headers", {})
        tracking_headers = headers_data.get("tracking_headers", {})
        self.scores["tracking_header_count"] = len(tracking_headers)

    def _calculate_overall_score(self) -> None:
        """Calculate weighted overall privacy risk score."""
        dim_scores = self.scores["dimension_scores"]
        total_score = sum(d["score"] for d in dim_scores.values())
        max_score = sum(d["max_score"] for d in dim_scores.values())

        # Factor in security headers (better security = lower risk)
        sec_score = self.scores["security_header_score"]
        security_bonus = (sec_score["percentage"] / 100) * 10  # Max 10 point bonus

        # Factor in tracking headers (more tracking = higher risk)
        tracking_penalty = self.scores["tracking_header_count"] * 3

        adjusted_score = max(0, total_score - security_bonus + tracking_penalty)
        adjusted_max = max_score

        overall_pct = round((adjusted_score / adjusted_max) * 100, 1) if adjusted_max > 0 else 0

        self.scores["overall_score"] = {
            "raw_score": round(adjusted_score, 1),
            "max_score": adjusted_max,
            "percentage": min(overall_pct, 100),
            "risk_level": self._overall_risk_level(overall_pct),
            "security_bonus": round(security_bonus, 1),
            "tracking_penalty": tracking_penalty,
        }
        self.scores["overall_risk_level"] = self.scores["overall_score"]["risk_level"]

    def _overall_risk_level(self, pct: float) -> str:
        """Determine overall risk level from percentage."""
        if pct >= 75:
            return "CRITICAL"
        elif pct >= 55:
            return "HIGH"
        elif pct >= 35:
            return "MODERATE"
        elif pct >= 15:
            return "LOW"
        return "MINIMAL"

    def _generate_recommendations(self) -> None:
        """Generate actionable privacy improvement recommendations."""
        recommendations = []

        # Canvas fingerprint recommendations
        canvas = self.scores["dimension_scores"].get("canvas_fingerprint", {})
        if canvas.get("risk_level") == "high":
            recommendations.append({
                "priority": "HIGH",
                "category": "Canvas Fingerprint",
                "action": "Use a browser extension that randomizes canvas data (e.g., CanvasBlocker)",
                "impact": "Reduces tracking uniqueness by ~15%",
            })

        # WebGL recommendations
        webgl = self.scores["dimension_scores"].get("webgl_fingerprint", {})
        if webgl.get("risk_level") == "high":
            recommendations.append({
                "priority": "HIGH",
                "category": "WebGL Fingerprint",
                "action": "Disable WebGL or use privacy-focused browser that randomizes WebGL data",
                "impact": "Reduces tracking uniqueness by ~12%",
            })

        # Font recommendations
        font = self.scores["dimension_scores"].get("font_fingerprint", {})
        if font.get("risk_level") in ("high", "medium"):
            recommendations.append({
                "priority": "MEDIUM",
                "category": "Font Fingerprint",
                "action": "Limit installed fonts or use font fingerprint randomization",
                "impact": "Reduces tracking uniqueness by ~10%",
            })

        # Security headers
        sec = self.scores["security_header_score"]
        if sec["missing_headers"]:
            top_missing = sec["missing_headers"][:3]
            recommendations.append({
                "priority": "HIGH",
                "category": "Security Headers",
                "action": f"Implement missing security headers: {', '.join(top_missing)}",
                "impact": f"Improves security score from {sec['grade']} to A",
            })

        # Cookie recommendations
        cookie = self.scores["dimension_scores"].get("cookie_fingerprint", {})
        if cookie.get("risk_level") in ("high", "medium"):
            recommendations.append({
                "priority": "MEDIUM",
                "category": "Cookie Privacy",
                "action": "Configure browser to block third-party cookies and use SameSite=Strict",
                "impact": "Reduces cross-site tracking significantly",
            })

        # Audio fingerprint
        audio = self.scores["dimension_scores"].get("audio_fingerprint", {})
        if audio.get("risk_level") in ("high", "medium"):
            recommendations.append({
                "priority": "LOW",
                "category": "Audio Fingerprint",
                "action": "Disable AudioContext API or use browser that randomizes audio output",
                "impact": "Reduces tracking uniqueness by ~8%",
            })

        # General recommendations
        recommendations.append({
            "priority": "MEDIUM",
            "category": "General Privacy",
            "action": "Use privacy-focused browsers like Firefox with strict tracking protection",
            "impact": "Reduces overall fingerprint uniqueness by ~30%",
        })

        recommendations.append({
            "priority": "LOW",
            "category": "VPN/Proxy",
            "action": "Use a VPN to mask IP address and add noise to network fingerprints",
            "impact": "Reduces IP-based tracking and network fingerprinting",
        })

        # Sort by priority
        priority_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        recommendations.sort(key=lambda r: priority_order.get(r["priority"], 99))

        self.scores["recommendations"] = recommendations

    def _generate_summary(self) -> None:
        """Generate human-readable summary of privacy assessment."""
        overall = self.scores["overall_score"]
        risk = overall["risk_level"]
        pct = overall["percentage"]

        summaries = {
            "CRITICAL": (
                f"🔴 CRITICAL PRIVACY RISK ({pct}%): Your browser fingerprint is highly unique "
                f"and identifiable. Immediate action recommended to protect your privacy."
            ),
            "HIGH": (
                f"🟠 HIGH PRIVACY RISK ({pct}%): Your browser exposes significant identifying "
                f"information. Several improvements can reduce your trackability."
            ),
            "MODERATE": (
                f"🟡 MODERATE PRIVACY RISK ({pct}%): Your browser has some privacy protections "
                f"but can still be tracked. Consider the recommended improvements."
            ),
            "LOW": (
                f"🟢 LOW PRIVACY RISK ({pct}%): Your browser has good privacy protections. "
                f"Minor improvements could further enhance your privacy."
            ),
            "MINIMAL": (
                f"🔵 MINIMAL PRIVACY RISK ({pct}%): Excellent privacy configuration. "
                f"Your browser fingerprint is difficult to track."
            ),
        }

        self.scores["summary"] = summaries.get(risk, "Unable to assess privacy risk.")
