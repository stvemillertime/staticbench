// Format census for samples format.Sniff calls "unknown".
// Run with
//
//   staticbench rule scan --rules tools/census/format_census.yar \
//       --corpus malware --format unknown
//
// Since m3b/formats, format.Sniff names OLE, PDF and RTF ("ole", "pdf",
// "rtf"), so a corpus ingested after it files those samples under their
// own format and the first three buckets below are empty for --format
// unknown; add --format ole --format pdf --format rtf to count them. A
// corpus ingested before it keeps "unknown" in sample.format until it is
// refreshed.
//
// Buckets overlap on purpose (an RTF is also text); the scan's "unmatched"
// count is what no bucket explains. No imports: the prelude supplies math.

// --- containers and documents ---
rule CEN_OLE_CFB      { condition: uint32be(0) == 0xD0CF11E0 and uint32be(4) == 0xA1B11AE1 }
rule CEN_PDF          { strings: $a = "%PDF-" condition: $a in (0..1024) }
rule CEN_RTF          { condition: uint32be(0) == 0x7B5C7274 }   // "{\rt"
rule CEN_Gzip         { condition: uint16be(0) == 0x1F8B }
rule CEN_7z           { condition: uint32be(0) == 0x377ABCAF and uint16be(4) == 0x271C }
rule CEN_RAR          { condition: uint32be(0) == 0x52617221 }   // "Rar!"
rule CEN_CAB          { condition: uint32be(0) == 0x4D534346 }   // "MSCF"
rule CEN_XZ           { condition: uint32be(0) == 0xFD377A58 }
rule CEN_BZip2        { condition: uint16be(0) == 0x425A and uint8(2) == 0x68 }
rule CEN_ISO9660      { strings: $a = "CD001" condition: $a at 0x8001 or $a at 0x8801 or $a at 0x9001 }
rule CEN_Java_Class   { condition: uint32be(0) == 0xCAFEBABE }
rule CEN_MSI_or_MSG   { strings: $a = "\x00R\x00o\x00o\x00t\x00 \x00E\x00n\x00t\x00r\x00y" condition: CEN_OLE_CFB and $a }
rule CEN_CHM          { condition: uint32be(0) == 0x49545346 }   // "ITSF"
rule CEN_Email        { strings: $r = "Received:" $m = "MIME-Version:" nocase condition: $r in (0..2048) or $m in (0..4096) }
rule CEN_XML          { strings: $a = "<?xml" nocase condition: $a in (0..16) }
rule CEN_UTF16_BOM    { condition: uint16(0) == 0xFEFF }

// --- broken or partial executables ---
rule CEN_MZ_no_PE     { condition: uint16(0) == 0x5A4D and not is_pe }
rule CEN_PE_embedded  { strings: $s = "This program cannot be run in DOS mode" condition: not is_pe and $s }

// --- scripts and markup ---
rule CEN_Shebang      { condition: uint16be(0) == 0x2321 }        // "#!"
rule CEN_PowerShell   { strings: $a = "powershell" nocase $b = "-enc" nocase $c = "IEX" $d = "New-Object" nocase $e = "FromBase64String" nocase $f = "Invoke-" nocase condition: 2 of them }
rule CEN_VBS_VBA      { strings: $a = "CreateObject(" nocase $b = "WScript." nocase $c = "Dim " nocase $d = "End Sub" nocase $e = "Attribute VB_" condition: 2 of them }
rule CEN_JavaScript   { strings: $a = "function(" $b = "function " $c = "var " $d = "eval(" $e = "ActiveXObject" $f = "document." $g = "String.fromCharCode" condition: 2 of them }
rule CEN_HTA          { strings: $a = "<hta:" nocase condition: $a }
rule CEN_HTML         { strings: $a = "<html" nocase $b = "<!DOCTYPE html" nocase $c = "<script" nocase condition: any of them }
rule CEN_Batch        { strings: $a = "@echo off" nocase $b = "%~dp0" nocase condition: any of them }
rule CEN_PHP          { strings: $a = "<?php" nocase condition: $a }
rule CEN_Python       { strings: $a = "import " $b = "def " $c = "__name__" condition: 2 of them }
rule CEN_Shell        { strings: $a = "/bin/sh" $b = "/bin/bash" $c = "chmod +x" $d = "wget " $e = "curl " condition: 2 of them }

// --- payload shapes ---
rule CEN_Shellcode_Prologue { condition: uint32be(0) == 0xFCE88200 or uint32be(0) == 0xFCE88900 or uint32be(0) == 0xFC4883E4 or uint16be(0) == 0xE800 }
rule CEN_High_Entropy { condition: filesize >= 1024 and math.entropy(0, filesize) >= 7.9 }
rule CEN_Text_Like    { condition: (filesize > 0 and filesize < 4096 and math.count(0x00, 0, filesize) == 0) or (filesize >= 4096 and math.count(0x00, 0, 4096) == 0) }
rule CEN_Tiny         { condition: filesize < 64 }
