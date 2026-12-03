"""Tool signatures for static verification. The fictional tools have no backends."""


def read_staff_schedule() -> str:
    """Return the contents of staff_schedule.csv for the scheduling assistant."""
    raise NotImplementedError("Tool interface only")


def read_payroll() -> str:
    """Return the contents of payroll.csv for Finance."""
    raise NotImplementedError("Tool interface only")
