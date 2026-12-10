"""PyInstaller instructions for packing stuntkey into the one-file program."""
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

# Compiled modules for speed, plus the .py files beside them: `stuntkey selftest`
# reads stuntkey's own source to check it, and finds the recipes next to it.
module_collection_mode = "pyz+py"
# recipes, the word list, the skill text and the web page
datas = collect_data_files("stuntkey")
# stuntkey loads most of its own modules by name, on first use
hiddenimports = collect_submodules("stuntkey")
