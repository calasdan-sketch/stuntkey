"""Start of the one-file stuntkey program (built by packaging/binary/build.py).

PyInstaller packs this file, the stuntkey package and a private copy of Python
into one program. It only hands over to the normal command line.
"""
import sys

from stuntkey.cli import main

if __name__ == "__main__":
    sys.exit(main())
