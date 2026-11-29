"""Detection rules, one file per rule. Add new rules to `ALL_RULES`."""

from __future__ import annotations

from app.detect.base import Rule
from app.detect.rules.r01_ssh_brute_force import SshBruteForce
from app.detect.rules.r02_success_after_failures import SuccessAfterFailures
from app.detect.rules.r03_privileged_login import PrivilegedLogin
from app.detect.rules.r04_new_source import NewSource
from app.detect.rules.r05_new_user import NewUser
from app.detect.rules.r06_admin_rights import AdminRights
from app.detect.rules.r07_ssh_keys import SshKeys
from app.detect.rules.r08_privilege_misuse import PrivilegeMisuse
from app.detect.rules.r09_persistence import Persistence
from app.detect.rules.r10_defense_evasion import DefenseEvasion
from app.detect.rules.r11_packages import Packages
from app.detect.rules.r12_suspicious_exec import SuspiciousExec

ALL_RULES: tuple[Rule, ...] = (
    SshBruteForce(),
    SuccessAfterFailures(),
    PrivilegedLogin(),
    NewSource(),
    NewUser(),
    AdminRights(),
    SshKeys(),
    PrivilegeMisuse(),
    Persistence(),
    DefenseEvasion(),
    Packages(),
    SuspiciousExec(),
)
