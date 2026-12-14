"""Security header grading."""

from .core import HeaderFinding, HeaderGrade, grade_from_lines, grade_headers

__version__ = "0.1.0"
__all__ = ["HeaderFinding", "HeaderGrade", "grade_from_lines", "grade_headers"]
