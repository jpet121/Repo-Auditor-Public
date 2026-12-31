# Third-party notices

The MIT license in LICENSE covers Repo Auditor. It does not replace third-party terms. Desktop archives include component notices in notices/ and a runtime manifest with upstream package names, locations and hashes.

## Windows x64

The Windows edition uses selected native MSYS2 UCRT64 libraries with CPython 3.14.11 and Tcl/Tk 8.6.18. It uses the operating system's Universal CRT. No MSYS2 installation, Visual C++ redistributable or separate Python installation is needed.

The included libgcc runtime is distributed under GNU GPL version 3 or later with the GCC Runtime Library Exception 3.1. Obtain the matching source, patches and build recipe in mingw-w64-gcc-16.2.0-9.src.tar.zst beside the Windows release or from [MSYS2](https://repo.msys2.org/mingw/sources/mingw-w64-gcc-16.2.0-9.src.tar.zst). See notices/libgcc/ for the terms. The XZ component is liblzma only (0BSD). Zstandard is used under its BSD license.

## Linux x64

The Linux edition uses a subset of Astral's [CPython 3.14.11 distribution](https://github.com/astral-sh/python-build-standalone/releases/tag/20261215) with Tcl/Tk 9.0.5. Portions of this software are copyright © The FreeType Project (www.freetype.org). All rights reserved. The optional Berkeley DB extension is excluded. Some upstream notices cover modules absent from this distribution.

## Scope

Both runtimes are trimmed for Repo Auditor. No interpreter binaries were modified. Do not use the embedded interpreter as a general Python installation. Git, system build tools, the optional review engine, private signing material and benchmark payloads are excluded. Benchmark metadata identifies external projects whose source and packages retain their own licenses.
