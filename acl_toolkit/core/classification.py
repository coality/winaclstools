"""Classification heuristics for identities."""

import re
from typing import List, Pattern

from core.models import IdentityType, IdentitySummary


class IdentityClassifier:
    """Classifies identities based on patterns."""

    def __init__(
        self,
        ignored_accounts: List[str],
        service_accounts: List[str],
        service_patterns: List[str],
        group_patterns: List[str],
        builtin_accounts: List[str],
    ):
        self.ignored_accounts = set(ignored_accounts)
        self.service_accounts = set(service_accounts)
        self.service_patterns: List[Pattern] = [
            re.compile(p, re.IGNORECASE) for p in service_patterns
        ]
        self.group_patterns: List[Pattern] = [
            re.compile(p, re.IGNORECASE) for p in group_patterns
        ]
        self.builtin_accounts = set(builtin_accounts)

    def classify(self, identity: str) -> tuple[IdentityType, float, str]:
        """Classify an identity and return (type, confidence, comment)."""
        if identity in self.ignored_accounts:
            return IdentityType.BUILTIN, 1.0, "Explicitly ignored"

        if identity in self.builtin_accounts:
            return IdentityType.BUILTIN, 1.0, "Builtin account"

        if identity in self.service_accounts:
            return IdentityType.SERVICE, 1.0, "Explicitly marked as service"

        for pattern in self.service_patterns:
            if pattern.match(identity):
                return (
                    IdentityType.SERVICE,
                    0.9,
                    f"Matched service pattern: {pattern.pattern}",
                )

        for pattern in self.group_patterns:
            if pattern.match(identity):
                return (
                    IdentityType.GROUP,
                    0.8,
                    f"Matched group pattern: {pattern.pattern}",
                )

        if self._is_human_probable(identity):
            return IdentityType.HUMAN_PROBABLE, 0.6, "Likely human user based on naming"

        return IdentityType.UNKNOWN, 0.5, "No classification match"

    def _is_human_probable(self, identity: str) -> bool:
        """Check if identity looks like a human user."""
        name = identity.split("\\")[-1] if "\\" in identity else identity
        human_indicators = [
            r"^[a-z]\.[a-z]+$",
            r"^[a-z]{2,}\d*$",
        ]
        for pattern in human_indicators:
            if re.match(pattern, name, re.IGNORECASE):
                return True
        return False

    def process_summary(self, summary: IdentitySummary) -> IdentitySummary:
        """Update summary with classification."""
        id_type, confidence, comment = self.classify(summary.identity)
        summary.suggested_type = id_type
        summary.confidence = confidence
        summary.comment = comment
        return summary
