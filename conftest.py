"""Shared pytest setup.

pytest loads this file before the tests. Because it sits in the project's top
folder, pytest adds that folder to the import path, so tests in test/ can
import project code with "from src. ..." imports.
"""
