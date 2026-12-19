"""Paper-ballot optical scanning, OMR, and precinct tabulation."""

from tabulator.ballot_spec import load_ballot_spec
from tabulator.omr import interpret_ballot
from tabulator.session import PrecinctSession

__all__ = ["PrecinctSession", "interpret_ballot", "load_ballot_spec"]
