# Automated Testing Framework — Auth System
### Python | Pytest | Security Testing

---

## Overview

This project is an automated testing framework built to validate the behaviour of a
user authentication and access control system. It demonstrates core security testing
concepts including **boundary value analysis**, **equivalence partitioning**, and
**role-based access control (RBAC)** validation.

The system under test (`auth_system.py`) simulates a real-world authentication module
with password policies, user login, and role-based resource access — components
commonly found in SaaS platforms.

---

## Project Structure

```
testing_framework/
│
├── auth_system.py          # The system being tested (auth + RBAC logic)
├── test_auth_system.py     # Full test suite (25 test cases)
├── pytest.ini              # Pytest config — enables verbose output + HTML report
├── report.html             # Auto-generated after running tests (see below)
└── README.md               # This file
```

---

## Testing Techniques

### Equivalence Partitioning
Inputs are divided into classes that should behave the same way.
Instead of testing every possible password, we test one from each class:
- Valid passwords
- Missing uppercase / lowercase / digit / special character
- Inactive accounts, unknown users, wrong passwords

### Boundary Value Analysis
Tests values at the exact edge of valid ranges, where bugs are most likely:
- Password length of **7** (just below min) → should fail
- Password length of **8** (exact min) → should pass
- Password length of **64** (exact max) → should pass
- Password length of **65** (just above max) → should fail

---

## How to Run

**1. Install dependencies**
```bash
pip install pytest pytest-html
```

**2. Run the test suite**
```bash
pytest
```

**3. View the report**
Open `report.html` in your browser — it shows all test results with pass/fail status,
execution time, and failure details.

---

## Test Coverage Summary

| Module                  | Tests | Techniques Used                        |
|-------------------------|-------|----------------------------------------|
| Password Validation     | 10    | BVA (length), EP (rule violations)     |
| User Authentication     | 6     | EP (valid/invalid credential classes)  |
| Role-Based Access Control | 5   | EP (role/resource permission matrix)   |
| **Total**               | **21**|                                        |

---

## Key Concepts Demonstrated

- **Security policy enforcement** — password rules modelled after real-world standards
- **Access control testing** — verifying that roles cannot exceed their permissions
- **Audit-ready reporting** — auto-generated HTML reports for every test run
- **Defensive testing** — edge cases like empty inputs and non-string types are handled
