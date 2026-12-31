@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "runtime=%USERPROFILE%\.local\share\repo-auditor\Runtime\Windows"
if exist "%runtime%\bin\python.exe" goto bundled
where py >nul 2>&1
if errorlevel 1 goto system
py -3.14 -B -E -s app.py %*
goto done
:system
python -B -E -s app.py %*
goto done
:bundled
set "TCL_LIBRARY=%runtime%\lib\tcl8.6"
set "TK_LIBRARY=%runtime%\lib\tk8.6"
"%runtime%\bin\python.exe" -B -E -s app.py %*
:done
set "result=%errorlevel%"
popd
exit /b %result%
