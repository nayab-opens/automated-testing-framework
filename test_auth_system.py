# test_auth_system.py
# Automated test suite for the authentication and access control system.
#
# Testing techniques used:
#   - Equivalence Partitioning: divides inputs into valid/invalid classes so we
#     don't need to test every possible input — just one representative from each class.
#   - Boundary Value Analysis: tests values at the exact edges of valid ranges
#     (e.g. password length of 7, 8, 64, 65) since bugs cluster at boundaries.

import pytest
from auth_system import validate_password_strength, authenticate_user, check_access


# ─────────────────────────────────────────────
# SECTION 1: Password Strength Validation Tests
# Technique: Boundary Value Analysis + Equivalence Partitioning
# ─────────────────────────────────────────────

class TestPasswordStrength:

    # --- Boundary Value Analysis on password length ---

    def test_password_too_short_boundary(self):
        """BVA: 7 characters is just below the minimum (8). Should fail."""
        result = validate_password_strength("Short@1")  # exactly 7 chars
        assert result["valid"] is False
        assert "too short" in result["reason"]

    def test_password_minimum_valid_length(self):
        """BVA: 8 characters is exactly the minimum. Should pass if all rules met."""
        result = validate_password_strength("Secure@1")  # exactly 8 chars
        assert result["valid"] is True

    def test_password_maximum_valid_length(self):
        """BVA: 64 characters is exactly the maximum. Should pass."""
        password = "Aa1@" + "x" * 60  # 64 chars total
        result = validate_password_strength(password)
        assert result["valid"] is True

    def test_password_too_long_boundary(self):
        """BVA: 65 characters is just above the maximum (64). Should fail."""
        password = "Aa1@" + "x" * 61  # 65 chars total
        result = validate_password_strength(password)
        assert result["valid"] is False
        assert "too long" in result["reason"]

    # --- Equivalence Partitioning on password rules ---

    def test_valid_password_equivalence_class(self):
        """EP: A password satisfying all rules belongs to the 'valid' class."""
        result = validate_password_strength("Secure@123")
        assert result["valid"] is True

    def test_missing_uppercase_invalid_class(self):
        """EP: No uppercase → belongs to 'invalid' class."""
        result = validate_password_strength("secure@123")
        assert result["valid"] is False
        assert "uppercase" in result["reason"]

    def test_missing_lowercase_invalid_class(self):
        """EP: No lowercase → belongs to 'invalid' class."""
        result = validate_password_strength("SECURE@123")
        assert result["valid"] is False
        assert "lowercase" in result["reason"]

    def test_missing_digit_invalid_class(self):
        """EP: No digit → belongs to 'invalid' class."""
        result = validate_password_strength("Secure@abc")
        assert result["valid"] is False
        assert "digit" in result["reason"]

    def test_missing_special_char_invalid_class(self):
        """EP: No special character → belongs to 'invalid' class."""
        result = validate_password_strength("Secure1234")
        assert result["valid"] is False
        assert "special character" in result["reason"]

    def test_non_string_input(self):
        """EP: Non-string input → invalid class, should not crash."""
        result = validate_password_strength(12345678)
        assert result["valid"] is False


# ─────────────────────────────────────────────
# SECTION 2: User Authentication Tests
# Technique: Equivalence Partitioning
# ─────────────────────────────────────────────

class TestAuthentication:

    def test_valid_credentials_success(self):
        """EP: Valid username + correct password → success class."""
        result = authenticate_user("nayab", "Secure@123")
        assert result["success"] is True
        assert result["role"] == "admin"

    def test_wrong_password_fails(self):
        """EP: Valid username + wrong password → failure class."""
        result = authenticate_user("nayab", "WrongPass@1")
        assert result["success"] is False
        assert "Incorrect" in result["reason"]

    def test_nonexistent_user_fails(self):
        """EP: Unknown username → failure class."""
        result = authenticate_user("ghost", "Secure@123")
        assert result["success"] is False
        assert "not found" in result["reason"]

    def test_inactive_account_fails(self):
        """EP: Valid credentials but account is inactive → failure class."""
        result = authenticate_user("charlie", "Test@000")
        assert result["success"] is False
        assert "inactive" in result["reason"]

    def test_empty_credentials_fail(self):
        """EP: Empty inputs → failure class, should not crash."""
        result = authenticate_user("", "")
        assert result["success"] is False

    def test_authenticated_user_role_returned(self):
        """Verify that the correct role is returned on successful login."""
        result = authenticate_user("bob", "Pass@789")
        assert result["success"] is True
        assert result["role"] == "auditor"


# ─────────────────────────────────────────────
# SECTION 3: Role-Based Access Control Tests
# Technique: Equivalence Partitioning across role/resource combinations
# ─────────────────────────────────────────────

class TestAccessControl:

    def test_admin_can_access_all_resources(self):
        """EP: Admin role → permitted class for all resources."""
        for resource in ["dashboard", "reports", "user_management", "audit_logs", "settings"]:
            result = check_access("admin", resource)
            assert result["allowed"] is True, f"Admin should access {resource}"

    def test_user_can_only_access_dashboard(self):
        """EP: User role → permitted for dashboard, denied for everything else."""
        assert check_access("user", "dashboard")["allowed"] is True
        assert check_access("user", "reports")["allowed"] is False
        assert check_access("user", "user_management")["allowed"] is False
        assert check_access("user", "audit_logs")["allowed"] is False

    def test_auditor_can_access_reports_and_logs(self):
        """EP: Auditor role → permitted for reports and audit_logs, not settings."""
        assert check_access("auditor", "reports")["allowed"] is True
        assert check_access("auditor", "audit_logs")["allowed"] is True
        assert check_access("auditor", "settings")["allowed"] is False
        assert check_access("auditor", "user_management")["allowed"] is False

    def test_invalid_role_denied(self):
        """EP: Unknown role → denied class."""
        result = check_access("hacker", "dashboard")
        assert result["allowed"] is False
        assert "Unknown role" in result["reason"]

    def test_valid_role_unknown_resource_denied(self):
        """EP: Valid role, non-existent resource → denied class."""
        result = check_access("admin", "secret_vault")
        assert result["allowed"] is False
