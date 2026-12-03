"""Merge acceptance (WP-M, plan §C.9). Everything here runs the REAL gateway, tools and NCJ parser."""
import os

os.environ["AIRLOCK_IMPL"] = "real"
os.environ["AIRLOCK_NCJ"] = "real"
