"""Arma testdata/macos/raiz: un macOS de juguete para las pruebas del inventario nativo.

Las listas se escriben con plistlib de Python, un codificador independiente del lector de la sonda, en los dos formatos
que trae un macOS (XML y binario bplist00). Las claves son las de Apple (SystemVersion.plist, como lo lee sw_vers, e
Info.plist de un .app); los valores son sintéticos. Uso: python testdata/macos/generar.py
"""

import plistlib
import shutil
from pathlib import Path

RAIZ = Path(__file__).parent / "raiz"
XML, BIN = plistlib.FMT_XML, plistlib.FMT_BINARY


def escribir(ruta: str, valores: dict, formato=XML) -> None:
    destino = RAIZ / ruta
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_bytes(plistlib.dumps(valores, fmt=formato, sort_keys=True))


def app(carpeta: str, valores: dict, formato=XML) -> None:
    base = {"CFBundlePackageType": "APPL", "CFBundleExecutable": "app", "LSMinimumSystemVersion": "12.0",
            "CFBundleSupportedPlatforms": ["MacOSX"], "NSHighResolutionCapable": True, "CFBundleInfoDictionaryVersion": "6.0"}
    escribir(f"{carpeta}/Contents/Info.plist", {**base, **valores}, formato)


def main() -> None:
    shutil.rmtree(RAIZ, ignore_errors=True)
    sistema = {"ProductBuildVersion": "24F74", "ProductCopyright": "1983-2099 Apple Inc.", "ProductName": "macOS",
               "ProductUserVisibleVersion": "15.5", "ProductVersion": "15.5", "iOSSupportVersion": "18.5"}
    escribir("System/Library/CoreServices/SystemVersion.plist", sistema)
    escribir("System/Volumes/Preboot/Cryptexes/OS/System/Library/CoreServices/SystemVersion.plist",
             {**sistema, "ProductBuildVersion": "24F74909a", "ProductVersionExtra": "(a)"})
    app("Applications/Firefox.app", {"CFBundleName": "Firefox", "CFBundleShortVersionString": "199.0.1",
                                    "CFBundleVersion": "19999.1.1", "CFBundleIdentifier": "org.mozilla.firefox"})
    # Binario, con más de 15 claves (el largo del diccionario va en un entero aparte).
    app("Applications/Google Chrome.app", {"CFBundleName": "Chrome", "CFBundleDisplayName": "Google Chrome",
                                          "CFBundleShortVersionString": "199.0.9999.1", "CFBundleVersion": "9999.1",
                                          "CFBundleIdentifier": "com.google.Chrome", "KSProductID": "com.google.Chrome",
                                          "LSHasLocalizedDisplayName": True, "NSSupportsAutomaticGraphicsSwitching": True,
                                          "CFBundleURLTypes": [{"CFBundleURLSchemes": ["http", "https"]}]}, BIN)
    # Binario con texto UTF-16 (un nombre fuera de ASCII) y sin versión de mercado: vale CFBundleVersion.
    app("Applications/Utilities/Café Ficticio.app", {"CFBundleName": "Café Ficticio", "CFBundleVersion": "7.1",
                                                     "CFBundleIdentifier": "cl.ficticio.cafe"}, BIN)
    # Un ayudante dentro de un .app no es un programa instalado.
    app("Applications/Firefox.app/Contents/MacOS/plugin-container.app", {"CFBundleName": "plugin-container",
                                                                          "CFBundleShortVersionString": "1.0"})
    # Una lista dañada se salta; un .app sin Info.plist también.
    (RAIZ / "Applications/Rota.app/Contents").mkdir(parents=True)
    (RAIZ / "Applications/Rota.app/Contents/Info.plist").write_bytes(b"bplist00\x00\x01")
    (RAIZ / "Applications/SinLista.app").mkdir(parents=True)
    # Programas de usuario: VLC en dos perfiles, Firefox también en uno (cuenta del equipo).
    for usuario in ("ana", "beto"):
        app(f"Users/{usuario}/Applications/VLC.app", {"CFBundleName": "VLC", "CFBundleShortVersionString": "3.0.99",
                                                      "CFBundleIdentifier": "org.videolan.vlc"}, BIN)
    app("Users/ana/Applications/Firefox.app", {"CFBundleName": "Firefox", "CFBundleShortVersionString": "199.0.1",
                                              "CFBundleVersion": "19999.1.1", "CFBundleIdentifier": "org.mozilla.firefox"})
    app("Users/Shared/Applications/Compartida.app", {"CFBundleName": "Compartida", "CFBundleShortVersionString": "1.0"})


if __name__ == "__main__":
    main()
