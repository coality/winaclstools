"""Tests for identity classification."""

import pytest
from core.classification import IdentityClassifier
from core.models import IdentityType


class TestIdentityClassifier:
    """Tests for IdentityClassifier."""

    @pytest.fixture
    def classifier(self):
        """Create a classifier with test data."""
        return IdentityClassifier(
            ignored_accounts=[
                "BUILTIN\\Administrators",
                "NT AUTHORITY\\SYSTEM",
                "CREATOR OWNER",
            ],
            service_accounts=[
                "DOM\\svc_backup",
                "DOM\\svc_sql",
            ],
            service_patterns=[
                r"^DOM\\svc_",
                r"^DOM\\sql_",
                r"^DOM\\app_",
            ],
            group_patterns=[
                r".*_RW$",
                r".*_RO$",
            ],
            builtin_accounts=[
                "BUILTIN\\Administrators",
                "NT AUTHORITY\\SYSTEM",
                "CREATOR OWNER",
            ],
        )

    def test_ignored_account_classification(self, classifier):
        """Test that ignored accounts are classified as Builtin."""
        id_type, confidence, comment = classifier.classify("BUILTIN\\Administrators")

        assert id_type == IdentityType.BUILTIN
        assert confidence == 1.0
        assert "Explicitly ignored" in comment

    def test_builtin_account_classification(self, classifier):
        """Test that builtin accounts are classified as Builtin."""
        id_type, confidence, comment = classifier.classify("NT AUTHORITY\\SYSTEM")

        assert id_type == IdentityType.BUILTIN
        assert confidence == 1.0

    def test_explicit_service_account(self, classifier):
        """Test explicit service account classification."""
        id_type, confidence, comment = classifier.classify("DOM\\svc_backup")

        assert id_type == IdentityType.SERVICE
        assert confidence == 1.0
        assert "Explicitly marked" in comment

    def test_service_pattern_match(self, classifier):
        """Test service account pattern matching."""
        id_type, confidence, comment = classifier.classify("DOM\\svc_myapp")

        assert id_type == IdentityType.SERVICE
        assert confidence == 0.9
        assert "Matched service pattern" in comment

    def test_sql_service_pattern(self, classifier):
        """Test SQL service pattern matching."""
        id_type, confidence, comment = classifier.classify("DOM\\sql_server")

        assert id_type == IdentityType.SERVICE
        assert confidence == 0.9

    def test_group_pattern_rw(self, classifier):
        """Test group pattern matching for RW suffix."""
        id_type, confidence, comment = classifier.classify("DOM\\Finance_RW")

        assert id_type == IdentityType.GROUP
        assert confidence == 0.8
        assert "Matched group pattern" in comment

    def test_group_pattern_ro(self, classifier):
        """Test group pattern matching for RO suffix."""
        id_type, confidence, comment = classifier.classify("DOM\\HR_RO")

        assert id_type == IdentityType.GROUP
        assert confidence == 0.8

    def test_human_probable_dot_naming(self, classifier):
        """Test human probable classification for dot naming."""
        id_type, confidence, comment = classifier.classify("DOM\\j.dupont")

        assert id_type == IdentityType.HUMAN_PROBABLE
        assert confidence == 0.6

    def test_human_probable_simple_name(self, classifier):
        """Test human probable classification for simple names."""
        id_type, confidence, comment = classifier.classify("DOM\\jdupont")

        assert id_type == IdentityType.HUMAN_PROBABLE
        assert confidence == 0.6

    def test_unknown_classification(self, classifier):
        """Test unknown classification for unmatched identities."""
        id_type, confidence, comment = classifier.classify(
            "DOM\\UnknownAccount_Complex"
        )

        assert id_type == IdentityType.UNKNOWN
        assert confidence == 0.5

    def test_process_summary(self, classifier):
        """Test processing of IdentitySummary."""
        from core.models import IdentitySummary

        summary = IdentitySummary(
            identity="DOM\\svc_backup",
            occurrences=10,
            paths_count=5,
            permissions_seen=["WRITE"],
        )

        result = classifier.process_summary(summary)

        assert result.suggested_type == IdentityType.SERVICE
        assert result.confidence == 1.0

    def test_case_insensitive_patterns(self, classifier):
        """Test that patterns are case insensitive."""
        id_type, confidence, comment = classifier.classify("DOM\\SVC_BACKUP")

        assert id_type == IdentityType.SERVICE

    def test_backslash_handling(self, classifier):
        """Test handling of backslash in identity names."""
        id_type, confidence, comment = classifier.classify("DOM\\jdupont")

        assert id_type == IdentityType.HUMAN_PROBABLE

    def test_backslash_handling_without_domain(self, classifier):
        """Test handling of identity without domain prefix."""
        id_type, confidence, comment = classifier.classify("jdupont")

        assert id_type == IdentityType.HUMAN_PROBABLE
