@echo off
setlocal
pushd "%~dp0.." || exit /b 1
set "MODE=onedir"
set "DEST=dist"
if /i "%~1"=="--onefile" (
    set "MODE=onefile"
    set "DEST=dist\onefile"
)
if not exist "venv\Scripts\python.exe" (
    echo Create the project venv first. See README.md.
    popd
    exit /b 1
)
"venv\Scripts\python.exe" -m PyInstaller --%MODE% --windowed --noupx ^
    --name PhishingChecker --icon "%CD%\desktop\checker.ico" ^
    --version-file "%CD%\desktop\version.txt" --paths "%CD%" ^
    --distpath "%DEST%" --workpath "build\%MODE%\work" --specpath "build\%MODE%" ^
    --collect-data customtkinter ^
    --additional-hooks-dir "%CD%\desktop\hooks" ^
    --hidden-import sklearn.pipeline --hidden-import sklearn.feature_extraction.text ^
    --hidden-import sklearn.naive_bayes --hidden-import sklearn.linear_model._logistic ^
    --collect-submodules phonenumbers.data --collect-submodules phonenumbers.carrierdata ^
    --collect-data tldextract --collect-data publicsuffixlist --collect-data whois --collect-data checkdmarc ^
    --copy-metadata checkdmarc --copy-metadata tldextract ^
    --add-data "%CD%\models\sms_spam_model.pkl:models" ^
    --add-data "%CD%\data\spam_numbers.db:data" ^
    --add-data "%CD%\desktop\checker.png:desktop" ^
    --add-data "%CD%\settings.json:." ^
    --add-data "%CD%\desktop\notices:notices" ^
    "desktop\main.py"
set "RC=%errorlevel%"
if "%RC%"=="0" echo Build complete in %DEST%
popd
exit /b %RC%
