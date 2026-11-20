"""Shared pytest setup.

pytest loads this file before the tests. Because it sits in the project's top
folder, pytest adds that folder to the import path, so tests in test/ can
import modules such as snort_parser and zeek_parser.
"""
