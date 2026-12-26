import os

# demo.main builds a shop when it is imported. The tests build their own; that one is never used.
os.environ.setdefault("DEMO_DB_URL", "sqlite:///unused_test.db")
