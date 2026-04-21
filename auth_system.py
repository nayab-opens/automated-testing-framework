# auth_system.py
# Simulates a basic user authentication and access control system.
# This is the "system under test" — the testing framework validates its behaviour.

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 64
VALID_ROLES = ["admin", "user", "auditor"]

# Simulated user database
USER_DB = {
    "nayab":   {"password": "Secure@123", "role": "admin",   "active": True},
    "alice":   {"password": "Hello@456",  "role": "user",    "active": True},
    "bob":     {"password": "Pass@789",   "role": "auditor", "active": True},
    "charlie": {"password": "Test@000",   "role": "user",    "active": False},  # inactive
}


def validate_password_strength(password: str) -> dict:
    """
    Validates password strength based on defined security policies.
    Returns a result dict with 'valid' (bool) and 'reason' (str).
    """
    if not isinstance(password, str):
        return {"valid": False, "reason": "Password must be a string"}
    if len(password) < MIN_PASSWORD_LENGTH:
        return {"valid": False, "reason": f"Password too short (min {MIN_PASSWORD_LENGTH} characters)"}
    if len(password) > MAX_PASSWORD_LENGTH:
        return {"valid": False, "reason": f"Password too long (max {MAX_PASSWORD_LENGTH} characters)"}
    if not any(c.isupper() for c in password):
        return {"valid": False, "reason": "Password must contain at least one uppercase letter"}
    if not any(c.islower() for c in password):
        return {"valid": False, "reason": "Password must contain at least one lowercase letter"}
    if not any(c.isdigit() for c in password):
        return {"valid": False, "reason": "Password must contain at least one digit"}
    if not any(c in "!@#$%^&*" for c in password):
        return {"valid": False, "reason": "Password must contain at least one special character (!@#$%^&*)"}
    return {"valid": True, "reason": "Password meets all requirements"}


def authenticate_user(username: str, password: str) -> dict:
    """
    Authenticates a user against the simulated database.
    Returns a result dict with 'success' (bool), 'role' (str or None), and 'reason' (str).
    """
    if not username or not password:
        return {"success": False, "role": None, "reason": "Username and password are required"}

    user = USER_DB.get(username)

    if user is None:
        return {"success": False, "role": None, "reason": "User not found"}
    if not user["active"]:
        return {"success": False, "role": None, "reason": "Account is inactive"}
    if user["password"] != password:
        return {"success": False, "role": None, "reason": "Incorrect password"}

    return {"success": True, "role": user["role"], "reason": "Authentication successful"}


def check_access(role: str, resource: str) -> dict:
    """
    Checks whether a given role has access to a specific resource.
    Implements role-based access control (RBAC).
    Returns a result dict with 'allowed' (bool) and 'reason' (str).
    """
    access_matrix = {
        "admin":   ["dashboard", "reports", "user_management", "audit_logs", "settings"],
        "auditor": ["dashboard", "reports", "audit_logs"],
        "user":    ["dashboard"],
    }

    if role not in VALID_ROLES:
        return {"allowed": False, "reason": f"Unknown role: {role}"}

    allowed_resources = access_matrix.get(role, [])
    if resource in allowed_resources:
        return {"allowed": True, "reason": f"Role '{role}' is permitted to access '{resource}'"}
    else:
        return {"allowed": False, "reason": f"Role '{role}' is not permitted to access '{resource}'"}
