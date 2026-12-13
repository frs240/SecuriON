"""The same credential injected at run time. The rule must stay quiet here."""

import os

DATABASE_PASSWORD = os.environ["DATABASE_PASSWORD"]
