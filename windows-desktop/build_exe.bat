@echo off
setlocal
echo === Membangun ShareLish-Windows.exe ===
python -m pip install --upgrade pip
pip install -r requirements.txt pyinstaller
pyinstaller --noconfirm --clean --onefile --windowed --name ShareLish-Windows --collect-all zeroconf --hidden-import=OpenSSL --hidden-import=cryptography main.py
echo.
if exist dist\ShareLish-Windows.exe (
    echo BERHASIL! File EXE tersedia di: dist\ShareLish-Windows.exe
) else (
    echo GAGAL membuat EXE. Periksa pesan error di atas.
)
pause
