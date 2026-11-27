"""Application configuration.

V5 fixed: the session signing key is read from the environment and the
application refuses to start when it is missing.  There is no usable default
in the code, so nothing sensitive lives in the repository.
"""

import os

SECRET_KEY = os.environ["SECRET_KEY"]  # fail closed: KeyError if unset

DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql://helpdesk:helpdesk@localhost:5432/helpdesk",
)

LOG_LEVEL = os.environ.get("LOG_LEVEL", "info")
