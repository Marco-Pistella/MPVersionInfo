# MPVersionInfo

**File information and executable inspection for Far Manager 3 (x86 and x64).**

MPVersionInfo is a Far Manager plugin for inspecting Windows files. It combines ordinary file metadata, PE executable information, .NET/CLR metadata, Authenticode signature results, manifest details, VERSIONINFO resources, consistency checks and on-demand file hashes in one place.

Version: **1.0.1**. The changes made in each version are listed in [CHANGELOG.TXT](CHANGELOG.TXT).

## Features

- **File details:** full path, size, file-system dates and attributes.
- **PE inspection:** PE32/PE32+, machine type, executable/DLL/driver type, subsystem, declared OS version, linker information, security flags, sections and debug/PDB information.
- **.NET metadata:** CLR/runtime versions, platform target, IL-only flag and strong-name-signed flag.
- **Digital signatures:** embedded Authenticode verification, signer/certificate information, timestamps and the number of additional (nested) signatures; Windows catalog lookup for PE files without an embedded signature.
- **Manifest information:** selected fields from embedded manifests and detection of a neighbouring external manifest.
- **VERSIONINFO:** fixed fields and string tables grouped by language/code page, including additional string keys.
- **Consistency checks:** compare numeric and textual file/product versions and check `OriginalFilename` against the actual file name.
- **Hashes:** MD5, SHA-1, SHA-256 and CRC-32, calculated on request.
- **Multiple files:** summary table, clipboard copy and CSV, TSV or text export.
- **Far integration:** Plugins menu in file panels, viewer and editor, plus custom panel content fields.
- **Configuration and translations:** selectable report sections, signature/revocation options and external `.lng` language files.

For the complete description, keyboard shortcuts, panel-column setup, build instructions and limitations, see [MPVersionInfo.txt](MPVersionInfo.txt).

## Requirements

- Far Manager 3, either x86 or x64.
- The supplied SDK headers set the default minimum Far build to **6682**. The build script allows an override through `MINFAR`, at the user's risk.
- Use the x86 plugin DLL with 32-bit Far Manager, and the x64 DLL with 64-bit Far Manager.

The plugin's Windows API imports are available from Windows Vista onward, but Far Manager itself may require a newer Windows version. The build targets the i386 instruction baseline for x86 and the x86-64 baseline for x64; see the detailed documentation for the build checks and caveats.

## Installation

1. Choose the directory matching your Far Manager architecture: `x86` or `x64`.
2. Copy both `MPVersionInfo.dll` and `MPVersionInfo_en.lng` into a dedicated plugin directory, for example:

   ```text
   %FARHOME%\Plugins\MPVersionInfo\
   ```

3. Restart Far Manager.

## Usage

Open the Plugins menu with **F11** and choose **Version Info**.

- With no selected files, the plugin displays the file under the cursor.
- With one selected file, it displays that file.
- With two or more selected files, it opens the multi-file summary table.

The plugin is also available from the viewer and editor menus.

### Command line

- `mpver:<file name>` shows one file.
- `mpver:<wildcard pattern>` shows the matching files in a table, for example `mpver:*.dll`.
- `mpver:` uses the current panel item or selection.

The wildcard pattern is applied to the file name only (the part after the last backslash): wildcard characters in the directory part of the path are not expanded. Relative paths are resolved against Far's current directory (normally the active panel's directory). The legacy `crver:` prefix is also accepted; use `mpver:` when CrFileVerInfo is installed alongside MPVersionInfo.

### Useful keys

- `F5`, `Ctrl+C`, `Ctrl+Ins`: copy the details report or table.
- `F6`: calculate hashes in the details window.
- `F2`: save the multi-file table.
- `Enter`: open the details of the selected table row.
- `Esc`: close a window, or cancel hash or table processing where applicable.

## Build from source

The project uses MSYS2. From the directory containing `build.bat`:

```bat
build.bat
build.bat x86
build.bat x64
build.bat all
build.bat ucrt64
build.bat mingw32 mingw64
```

The default build creates x86 with the `mingw32` toolchain and x64 with `clang64`. The other supported x64 toolchains are `mingw64` and `ucrt64`. If MSYS2 is not installed in `C:\msys64`, set `MSYS2_ROOT` before running the script.

The build script uses `objdump` or `llvm-objdump`, when available, for post-build checks of runtime imports and CPU instructions. These checks produce warnings rather than failing the build. They are skipped if no suitable disassembler is available, and if the disassembler fails or gives no usable output the script says that the DLL was not checked (it never reports a check as passed when it was not done). See [MPVersionInfo.txt](MPVersionInfo.txt) for details.

## Limitations

- Only regular file-system files are supported; archive and other plugin panels are not.
- External `.manifest` files are detected but their contents are not parsed.
- The .NET strong-name indication is read from the CLR header; it is not a cryptographic signature verification.
- Certificate revocation checking is disabled by default and can be enabled in the configuration. When it is enabled, Windows itself may contact the certificate authorities over the network; MPVersionInfo does not use any network function of its own and sends no data.
- A signature result of "could not be verified" (or "unknown" in the table) means that Windows could not do the check; it does not mean that the file is unsigned.
- When several string tables of a VERSIONINFO resource give different values for the same field, the details window shows all of them; the checks, the table and the panel columns use the first non-empty value in the order of the tables.
- Signature and signer panel columns can slow down large panels because files are verified individually.
- The plugin reports metadata declared by files; it does not calculate the exact minimum Windows version or CPU required to run them.

## Origin and licensing

MPVersionInfo is a substantially rewritten and expanded implementation originally inspired by [CrFileVerInfo](https://github.com/Vertigo093i/Far-CrFileVerInfo). Some portions of CrFileVerInfo code were reused or adapted during development. The original CrFileVerInfo copyright notices and BSD 3-Clause license text are retained in [NOTICE.txt](NOTICE.txt).

The original contributions to MPVersionInfo are released under the MIT License; see [LICENSE](LICENSE). This MIT License applies only to the original contributions by Marco Pistella: third-party components remain subject to their respective licenses and notices. The Far Manager Plugin SDK header in `common/plugin.hpp` retains its own copyright and license notices, and [NOTICE.txt](NOTICE.txt) reproduces the complete license texts of CrFileVerInfo and of the Far Manager Plugin SDK (including the exception for plugins). Please keep all third-party notices with source and binary distributions.

## Credits

- CrFileVerInfo: https://github.com/Vertigo093i/Far-CrFileVerInfo
- Far Manager and its Plugin SDK: https://github.com/FarGroup/FarManager
