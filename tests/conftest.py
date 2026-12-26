import os

# demo.main builds a shop when it is imported. Tests build their own; this one is never used.
os.environ["DEMO_DB_URL"] = "sqlite:///unused_test.db"
os.environ.pop("DEMO_BUGS", None)
