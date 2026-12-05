# -*- coding: utf-8 -*-
"""priaudit —— 离线优先级继承审计器（仅使用 Python 3.12 标准库）。"""

from .engine import AuditError, Auditor, Witness
from .reference import ReferenceAuditor

__all__ = ["AuditError", "Auditor", "Witness", "ReferenceAuditor"]
__version__ = "1.0.0"
