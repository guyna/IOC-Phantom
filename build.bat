@echo off
setlocal
cd /d "%~dp0"

python -m pip install -r requirements.txt
if errorlevel 1 (
  echo [!] pip failed
  exit /b 1
)

python -m PyInstaller --noconfirm --clean --onefile --windowed --name IOC_Phantom --hidden-import customtkinter --hidden-import darkdetect --hidden-import gui --hidden-import keyring.backends.Windows --collect-all customtkinter ioc_hunter_ai_combined.py
if errorlevel 1 (
  echo [!] PyInstaller failed
  exit /b 1
)

if not exist dist\IOC_Phantom.exe (
  echo [!] dist\IOC_Phantom.exe missing
  exit /b 1
)

copy /Y dist\IOC_Phantom.exe IOC_Phantom.exe >nul
if not exist config.json if exist config.example.json copy /Y config.example.json config.json >nul

echo.
echo [+] Ready: IOC_Phantom.exe
echo     First run asks for the pCloud link + password (saved in Windows Credential Manager).
echo     Optional fallback: config.json next to the EXE.
echo     Reports go to reports\
endlocal
