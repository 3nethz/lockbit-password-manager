# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec file for Lockbit application.
Build with: pyinstaller password_manager.spec
"""

a = Analysis(
    ['app.py'],
    pathex=[],
    binaries=[],
    datas=[
        
    ],
    hiddenimports=[
        'customtkinter',
        'CTkMessagebox',
        'pyperclip',
        'argon2',
        'sqlcipher3',
        'password_manager',
        'password_record',
        'password_utils',
        'vault',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=None)

exe = EXE(
    pyz,
    a.scripts,
    [],   # empty - binaries handled by COLLECT
    [],   # empty
    [],   # empty
    name='Lockbit',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon='icon.ico',  # set to 'icon.ico' if you have one
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    name='Lockbit',
)