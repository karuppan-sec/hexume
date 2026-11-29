DFIR Processor 0.1.0 for Windows (x64)
======================================

Run dfir-processor.exe. Keep all files of this folder together.
Requirements: Windows 10 or 11, 64-bit. No Python installation needed.

First start
1. Download Eric Zimmerman's tools (not included) with Get-ZimmermanTools.ps1
   from https://ericzimmerman.github.io
     -NetVersion 4   runs on the .NET Framework built into Windows
                     (AmcacheParser, SQLECmd and WxTCmd have no .NET 4 build)
     -NetVersion 10  all tools, needs the .NET 10 runtime
2. Settings > Eric Zimmerman's tools > choose that folder.
3. New Case > choose an E01/raw/VMDK/VHDX image or a triage folder
   (KAPE output). Details from the DFIR Imager's .case.json are filled in
   automatically when it sits next to the image.

Evidence is only ever opened read-only. YARA scans read files into memory;
nothing from the evidence is executed.

Check an installation (writes a JSON report):
    dfir-processor.exe --self-test report.json [--evidence image.E01]

Known limits in 0.1.0
- Not yet validated end to end on a real Windows E01 (tested on triage
  folders with genuine LNK files, YARA test rules, and dissect itself).
- Read-only / no-execute mounting of images is not implemented yet.

Third-party licenses: see THIRD-PARTY-NOTICES.txt (includes AGPL-3.0 notice).
