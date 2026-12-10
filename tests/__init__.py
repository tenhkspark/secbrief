# Marks tests/ as a regular package so `python3 -m unittest tests.test_secbrief`
# resolves this directory first; a site-packages `tests` package shadows the
# namespace package otherwise.
