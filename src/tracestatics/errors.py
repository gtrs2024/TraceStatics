"""Errors that are safe to show to the investigator."""


class TraceStaticsError(Exception):
    """Base class for every expected error."""


class NotFoundError(TraceStaticsError):
    """A case or evidence item does not exist."""


class IntakeError(TraceStaticsError):
    """A file could not be taken in as evidence."""


class AnalysisError(TraceStaticsError):
    """The isolated analysis process failed or was stopped."""
