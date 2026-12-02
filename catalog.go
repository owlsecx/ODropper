package main

import (
	"sort"
	"strings"
)

// ====================================================================
//  CATALOG (tool-specific knowledge base)
// ====================================================================

var catalog = []CatalogEntry{
	{
		ID: "DR-HTMLSMUG", Name: "HTML smuggling dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1027.006", Severity: "high",
		Summary:   "Build blob in browser via JS; download crafted file.",
		Detail:    "Build blob in browser via JS; download crafted file. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# HTML smuggling dropper", "# MITRE T1027.006"},
		Markers:   []string{"MSStream|Blob\\(", "saveAs\\(", "application/octet-stream"},
		Detection: []string{"Hunt markers of HTML smuggling dropper", "Map to T1027.006", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1027.006"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-MACRO", Name: "Office macro dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0011", Technique: "T1059.005", Severity: "high",
		Summary:   "VBA AutoOpen downloads and runs payload.",
		Detail:    "VBA AutoOpen downloads and runs payload. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Office macro dropper", "# MITRE T1059.005"},
		Markers:   []string{"AutoOpen|Auto_Open|Document_Open", "URLDownloadToFile|CreateObject\\(\\s*\\\"WScript\\.Shell\\\""},
		Detection: []string{"Hunt markers of Office macro dropper", "Map to T1059.005", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1059.005"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-LNK", Name: "Malicious LNK dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0011", Technique: "T1204.001", Severity: "high",
		Summary:   "LNK with powershell/cmd payload in Target/args.",
		Detail:    "LNK with powershell/cmd payload in Target/args. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Malicious LNK dropper", "# MITRE T1204.001"},
		Markers:   []string{"\\.lnk\\b", "TargetPath.*powershell", "IconLocation"},
		Detection: []string{"Hunt markers of Malicious LNK dropper", "Map to T1204.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1204.001"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-ISO", Name: "ISO/IMG container dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1553.005", Severity: "high",
		Summary:   "ISO/IMG mounts Mark-of-the-Web bypass then runs payload.",
		Detail:    "ISO/IMG mounts Mark-of-the-Web bypass then runs payload. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# ISO/IMG container dropper", "# MITRE T1553.005"},
		Markers:   []string{"\\.iso\\b|\\.img\\b", "Mark.of.the.Web|Zone\\.Identifier"},
		Detection: []string{"Hunt markers of ISO/IMG container dropper", "Map to T1553.005", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1553.005"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-CAB", Name: "CAB/SFX archive dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1560", Severity: "medium",
		Summary:   "CAB/SFX self-extracting dropper.",
		Detail:    "CAB/SFX self-extracting dropper. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# CAB/SFX archive dropper", "# MITRE T1560"},
		Markers:   []string{"makecab|expand\\.exe|\\.cab\\b", "SFX|WinRAR.*SFX"},
		Detection: []string{"Hunt markers of CAB/SFX archive dropper", "Map to T1560", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1560"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-MSI", Name: "MSI installer dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1218", Severity: "medium",
		Summary:   "MSI CustomAction runs payload.",
		Detail:    "MSI CustomAction runs payload. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# MSI installer dropper", "# MITRE T1218"},
		Markers:   []string{"CustomAction", "msiexec.*/i", "AlwaysInstallElevated"},
		Detection: []string{"Hunt markers of MSI installer dropper", "Map to T1218", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1218"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-JSCRIPT", Name: "JScript / HTA dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0011", Technique: "T1059.007", Severity: "high",
		Summary:   "HTA/JS downloads and executes stage.",
		Detail:    "HTA/JS downloads and executes stage. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# JScript / HTA dropper", "# MITRE T1059.007"},
		Markers:   []string{"mshta|ActiveXObject", "WScript\\.Shell", "ADODB\\.Stream"},
		Detection: []string{"Hunt markers of JScript / HTA dropper", "Map to T1059.007", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1059.007"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-VBS", Name: "VBScript dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0011", Technique: "T1059.005", Severity: "high",
		Summary:   "VBS download cradle + Shell.Run.",
		Detail:    "VBS download cradle + Shell.Run. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# VBScript dropper", "# MITRE T1059.005"},
		Markers:   []string{"CreateObject\\(\\s*\\\"MSXML2\\.XMLHTTP\\\"", "Shell\\.Run", "Adodb\\.Stream"},
		Detection: []string{"Hunt markers of VBScript dropper", "Map to T1059.005", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1059.005"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-POWERSHELL", Name: "PowerShell download cradle", Category: "Dropper", Platform: "windows",
		Tactic: "TA0011", Technique: "T1059.001", Severity: "high",
		Summary:   "IEX DownloadString cradle.",
		Detail:    "IEX DownloadString cradle. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# PowerShell download cradle", "# MITRE T1059.001"},
		Markers:   []string{"DownloadString|DownloadFile|DownloadData", "IEX\\s*\\(|Invoke-Expression|\\|\\s*IEX\\b", "Net\\.WebClient"},
		Detection: []string{"Hunt markers of PowerShell download cradle", "Map to T1059.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1059.001"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-CERTUTIL", Name: "certutil download dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA1105", Technique: "T1105", Severity: "high",
		Summary:   "certutil -urlcache / -decode staging.",
		Detail:    "certutil -urlcache / -decode staging. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# certutil download dropper", "# MITRE T1105"},
		Markers:   []string{"certutil.*-urlcache", "certutil.*-decode"},
		Detection: []string{"Hunt markers of certutil download dropper", "Map to T1105", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1105"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-BITS", Name: "BITS download dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA1105", Technique: "T1197", Severity: "high",
		Summary:   "bitsadmin / Start-BitsTransfer staging.",
		Detail:    "bitsadmin / Start-BitsTransfer staging. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# BITS download dropper", "# MITRE T1197"},
		Markers:   []string{"bitsadmin.*/transfer", "Start-BitsTransfer"},
		Detection: []string{"Hunt markers of BITS download dropper", "Map to T1197", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1197"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-CURLWGET", Name: "curl/wget dropper", Category: "Dropper", Platform: "linux",
		Tactic: "TA1105", Technique: "T1105", Severity: "medium",
		Summary:   "curl/wget fetch + chmod + exec.",
		Detail:    "curl/wget fetch + chmod + exec. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# curl/wget dropper", "# MITRE T1105"},
		Markers:   []string{"curl\\s+.*-o\\s", "wget\\s+.*-O\\s", "chmod\\s+\\+x"},
		Detection: []string{"Hunt markers of curl/wget dropper", "Map to T1105", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1105"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-PYTHON", Name: "Python dropper", Category: "Dropper", Platform: "cross",
		Tactic: "TA0011", Technique: "T1059.006", Severity: "medium",
		Summary:   "urllib/requests fetch + exec.",
		Detail:    "urllib/requests fetch + exec. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Python dropper", "# MITRE T1059.006"},
		Markers:   []string{"urllib|requests\\.get", "exec\\(|os\\.system"},
		Detection: []string{"Hunt markers of Python dropper", "Map to T1059.006", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1059.006"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-REFLECTIVE", Name: "Reflective DLL dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1620", Severity: "high",
		Summary:   "Load DLL from memory without LoadLibrary.",
		Detail:    "Load DLL from memory without LoadLibrary. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Reflective DLL dropper", "# MITRE T1620"},
		Markers:   []string{"ReflectiveLoader", "reflective.?dll"},
		Detection: []string{"Hunt markers of Reflective DLL dropper", "Map to T1620", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1620"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-DOTNET", Name: "In-memory .NET assembly load", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1620", Severity: "high",
		Summary:   "Assembly.Load(byte[]) of downloaded PE.",
		Detail:    "Assembly.Load(byte[]) of downloaded PE. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# In-memory .NET assembly load", "# MITRE T1620"},
		Markers:   []string{"\\[Reflection\\.Assembly\\]::Load|Assembly\\.Load(?:File|From)?\\s*\\(", "AppDomain.*Load|\\.EntryPoint\\.Invoke"},
		Detection: []string{"Hunt markers of In-memory .NET assembly load", "Map to T1620", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1620"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-SHELLCODE", Name: "Shellcode runner dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1055", Severity: "critical",
		Summary:   "VirtualAlloc + memcpy + CreateThread pattern.",
		Detail:    "VirtualAlloc + memcpy + CreateThread pattern. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Shellcode runner dropper", "# MITRE T1055"},
		Markers:   []string{"VirtualAlloc", "CreateThread|NtCreateThreadEx", "Marshal\\.Copy"},
		Detection: []string{"Hunt markers of Shellcode runner dropper", "Map to T1055", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1055"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-PROCESSINJ", Name: "Process injection dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1055", Severity: "high",
		Summary:   "WriteProcessMemory + CreateRemoteThread.",
		Detail:    "WriteProcessMemory + CreateRemoteThread. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Process injection dropper", "# MITRE T1055"},
		Markers:   []string{"WriteProcessMemory", "CreateRemoteThread", "OpenProcess"},
		Detection: []string{"Hunt markers of Process injection dropper", "Map to T1055", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1055"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-EARLYBIRD", Name: "Early-bird APC dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1055.004", Severity: "high",
		Summary:   "Queue APC on suspended process before resume.",
		Detail:    "Queue APC on suspended process before resume. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Early-bird APC dropper", "# MITRE T1055.004"},
		Markers:   []string{"CREATE_SUSPENDED", "QueueUserAPC"},
		Detection: []string{"Hunt markers of Early-bird APC dropper", "Map to T1055.004", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1055.004"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-PHOLLOW", Name: "Process hollowing dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1055.012", Severity: "high",
		Summary:   "Unmap + rewrite suspended process image.",
		Detail:    "Unmap + rewrite suspended process image. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Process hollowing dropper", "# MITRE T1055.012"},
		Markers:   []string{"NtUnmapViewOfSection", "CREATE_SUSPENDED"},
		Detection: []string{"Hunt markers of Process hollowing dropper", "Map to T1055.012", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1055.012"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-SIDELOAD", Name: "DLL sideload dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1574.002", Severity: "high",
		Summary:   "Plant DLL next to signed EXE.",
		Detail:    "Plant DLL next to signed EXE. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# DLL sideload dropper", "# MITRE T1574.002"},
		Markers:   []string{"sideload", "DllMain", "LoadLibrary"},
		Detection: []string{"Hunt markers of DLL sideload dropper", "Map to T1574.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1574.002"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-COM", Name: "COM-based dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1546.015", Severity: "medium",
		Summary:   "COM object downloads/runs payload.",
		Detail:    "COM object downloads/runs payload. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# COM-based dropper", "# MITRE T1546.015"},
		Markers:   []string{"CoCreateInstance", "InprocServer32"},
		Detection: []string{"Hunt markers of COM-based dropper", "Map to T1546.015", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1546.015"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-WMI", Name: "WMI dropper / remote", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1047", Severity: "high",
		Summary:   "WMI process call create of downloaded binary.",
		Detail:    "WMI process call create of downloaded binary. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# WMI dropper / remote", "# MITRE T1047"},
		Markers:   []string{"Win32_Process.*Create", "wmic.*process\\s+call\\s+create"},
		Detection: []string{"Hunt markers of WMI dropper / remote", "Map to T1047", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1047"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-MSBUILD", Name: "MSBuild inline task dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1127.001", Severity: "high",
		Summary:   "Inline C# task downloads/runs payload.",
		Detail:    "Inline C# task downloads/runs payload. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# MSBuild inline task dropper", "# MITRE T1127.001"},
		Markers:   []string{"CodeTaskFactory", "InlineTask", "msbuild"},
		Detection: []string{"Hunt markers of MSBuild inline task dropper", "Map to T1127.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1127.001"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-INSTALLUTIL", Name: "InstallUtil dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1218.004", Severity: "high",
		Summary:   "InstallUtil /U runs uninstall code.",
		Detail:    "InstallUtil /U runs uninstall code. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# InstallUtil dropper", "# MITRE T1218.004"},
		Markers:   []string{"installutil.*/U", "InstallUtil"},
		Detection: []string{"Hunt markers of InstallUtil dropper", "Map to T1218.004", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1218.004"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-REGSVR", Name: "regsvr32 / squiblydoo dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1218.010", Severity: "high",
		Summary:   "regsvr32 /i:http scrobj.dll.",
		Detail:    "regsvr32 /i:http scrobj.dll. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# regsvr32 / squiblydoo dropper", "# MITRE T1218.010"},
		Markers:   []string{"regsvr32.*/i:https?://", "scrobj\\.dll"},
		Detection: []string{"Hunt markers of regsvr32 / squiblydoo dropper", "Map to T1218.010", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1218.010"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-RUNDLL", Name: "rundll32 dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1218.011", Severity: "high",
		Summary:   "rundll32 javascript: or DLL export.",
		Detail:    "rundll32 javascript: or DLL export. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# rundll32 dropper", "# MITRE T1218.011"},
		Markers:   []string{"rundll32.*javascript:", "rundll32.*,"},
		Detection: []string{"Hunt markers of rundll32 dropper", "Map to T1218.011", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1218.011"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-CONTROL", Name: "control.exe CPL dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1218.002", Severity: "medium",
		Summary:   "control.exe loads malicious CPL.",
		Detail:    "control.exe loads malicious CPL. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# control.exe CPL dropper", "# MITRE T1218.002"},
		Markers:   []string{"control\\.exe.*\\.cpl", "Control_RunDLL"},
		Detection: []string{"Hunt markers of control.exe CPL dropper", "Map to T1218.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1218.002"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-MSHTA", Name: "mshta remote HTA dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1218.005", Severity: "critical",
		Summary:   "mshta http://...hta.",
		Detail:    "mshta http://...hta. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# mshta remote HTA dropper", "# MITRE T1218.005"},
		Markers:   []string{"mshta.*https?://", "mshta.*vbscript:"},
		Detection: []string{"Hunt markers of mshta remote HTA dropper", "Map to T1218.005", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1218.005"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-CLICKONCE", Name: "ClickOnce dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1204", Severity: "medium",
		Summary:   "ClickOnce .application downloads payload.",
		Detail:    "ClickOnce .application downloads payload. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# ClickOnce dropper", "# MITRE T1204"},
		Markers:   []string{"\\.application\\b", "dfsvc\\.exe", "ClickOnce"},
		Detection: []string{"Hunt markers of ClickOnce dropper", "Map to T1204", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1204"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-SANDBOX", Name: "Sandbox evasion in dropper", Category: "Dropper", Platform: "cross",
		Tactic: "TA0005", Technique: "T1497", Severity: "medium",
		Summary:   "Sleep / env checks before staging.",
		Detail:    "Sleep / env checks before staging. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Sandbox evasion in dropper", "# MITRE T1497"},
		Markers:   []string{"Sleep\\(\\s*[0-9]{5,}|Start-Sleep\\s+(?:-s\\w*\\s+)?[0-9]{2,}", "IsDebuggerPresent|CheckRemoteDebugger", "VMware|VirtualBox|VBOX|Win32_ComputerSystem"},
		Detection: []string{"Hunt markers of Sandbox evasion in dropper", "Map to T1497", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1497"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-MOTW", Name: "Mark-of-the-Web awareness", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1553.005", Severity: "medium",
		Summary:   "Dropper checks/removes Zone.Identifier.",
		Detail:    "Dropper checks/removes Zone.Identifier. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Mark-of-the-Web awareness", "# MITRE T1553.005"},
		Markers:   []string{"Zone\\.Identifier", "Unblock-File", "MotW"},
		Detection: []string{"Hunt markers of Mark-of-the-Web awareness", "Map to T1553.005", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1553.005"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-STAGED", Name: "Staged vs stageless", Category: "Dropper", Platform: "cross",
		Tactic: "TA0011", Technique: "T1105", Severity: "medium",
		Summary:   "Stager fetches second stage URL.",
		Detail:    "Stager fetches second stage URL. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Staged vs stageless", "# MITRE T1105"},
		Markers:   []string{"stager|stage.?2|second.?stage", "payload.?url"},
		Detection: []string{"Hunt markers of Staged vs stageless", "Map to T1105", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1105"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-ENCODED", Name: "Encoded payload blob", Category: "Dropper", Platform: "cross",
		Tactic: "TA0005", Technique: "T1027", Severity: "medium",
		Summary:   "Base64/hex/XOR embedded payload.",
		Detail:    "Base64/hex/XOR embedded payload. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Encoded payload blob", "# MITRE T1027"},
		Markers:   []string{"FromBase64String", "\\\\\\\\x[0-9a-fA-F]{2}", "-bxor"},
		Detection: []string{"Hunt markers of Encoded payload blob", "Map to T1027", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1027"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-MULTI", Name: "Multi-stage chain", Category: "Dropper", Platform: "cross",
		Tactic: "TA0011", Technique: "T1105", Severity: "high",
		Summary:   "3+ stage download chain.",
		Detail:    "3+ stage download chain. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Multi-stage chain", "# MITRE T1105"},
		Markers:   []string{"stage.?[123]", "next.?stage"},
		Detection: []string{"Hunt markers of Multi-stage chain", "Map to T1105", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1105"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-LIVING", Name: "LOLBin-only dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1218", Severity: "high",
		Summary:   "Uses only signed LOLBins for staging.",
		Detail:    "Uses only signed LOLBins for staging. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# LOLBin-only dropper", "# MITRE T1218"},
		Markers:   []string{"certutil|bitsadmin|mshta|regsvr32|rundll32"},
		Detection: []string{"Hunt markers of LOLBin-only dropper", "Map to T1218", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1218"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-EMAIL", Name: "Email attachment dropper", Category: "Dropper", Platform: "cross",
		Tactic: "TA0001", Technique: "T1566.001", Severity: "high",
		Summary:   "Attachment + user execution.",
		Detail:    "Attachment + user execution. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Email attachment dropper", "# MITRE T1566.001"},
		Markers:   []string{"Content-Disposition:\\s*attachment", "filename=.*\\.(docm|xlsm|js|vbs|iso)"},
		Detection: []string{"Hunt markers of Email attachment dropper", "Map to T1566.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1566.001"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-WEBDAV", Name: "WebDAV staging", Category: "Dropper", Platform: "windows",
		Tactic: "TA0011", Technique: "T1105", Severity: "medium",
		Summary:   "Fetch payload over WebDAV.",
		Detail:    "Fetch payload over WebDAV. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# WebDAV staging", "# MITRE T1105"},
		Markers:   []string{"\\\\\\\\.*@SSL\\\\\\\\DavWWWRoot", "WebDAV"},
		Detection: []string{"Hunt markers of WebDAV staging", "Map to T1105", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1105"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-SMB", Name: "SMB staging share", Category: "Dropper", Platform: "windows",
		Tactic: "TA0011", Technique: "T1105", Severity: "medium",
		Summary:   "Copy payload from attacker SMB share.",
		Detail:    "Copy payload from attacker SMB share. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# SMB staging share", "# MITRE T1105"},
		Markers:   []string{"copy\\s+\\\\\\\\\\\\\\\\", "net\\s+use\\s+\\\\\\\\\\\\\\\\"},
		Detection: []string{"Hunt markers of SMB staging share", "Map to T1105", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1105"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-PASTEBIN", Name: "Paste site staging", Category: "Dropper", Platform: "cross",
		Tactic: "TA0011", Technique: "T1102", Severity: "medium",
		Summary:   "Fetch stage from pastebin/gist.",
		Detail:    "Fetch stage from pastebin/gist. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Paste site staging", "# MITRE T1102"},
		Markers:   []string{"pastebin\\.com|gist\\.github|hastebin|rentry\\.co"},
		Detection: []string{"Hunt markers of Paste site staging", "Map to T1102", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1102"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-DISKLESS", Name: "Fileless dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1055", Severity: "critical",
		Summary:   "No file written; memory-only execution.",
		Detail:    "No file written; memory-only execution. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Fileless dropper", "# MITRE T1055"},
		Markers:   []string{"fileless", "in.?memory", "Assembly\\.Load"},
		Detection: []string{"Hunt markers of Fileless dropper", "Map to T1055", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1055"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-SIGNED", Name: "Signed binary proxy dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0005", Technique: "T1218", Severity: "high",
		Summary:   "Proxy execution via signed host binary.",
		Detail:    "Proxy execution via signed host binary. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Signed binary proxy dropper", "# MITRE T1218"},
		Markers:   []string{"signed.?proxy", "WDAC.?bypass"},
		Detection: []string{"Hunt markers of Signed binary proxy dropper", "Map to T1218", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1218"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-TEMPLATE", Name: "RTF/template injection", Category: "Dropper", Platform: "windows",
		Tactic: "TA0011", Technique: "T1221", Severity: "high",
		Summary:   "Remote template injection in Office.",
		Detail:    "Remote template injection in Office. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# RTF/template injection", "# MITRE T1221"},
		Markers:   []string{"template.*https?://", "INCLUDEPICTURE|IncludeText"},
		Detection: []string{"Hunt markers of RTF/template injection", "Map to T1221", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1221"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-DDE", Name: "DDE / field code dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0011", Technique: "T1559.002", Severity: "medium",
		Summary:   "DDEAUTO field executes command.",
		Detail:    "DDEAUTO field executes command. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# DDE / field code dropper", "# MITRE T1559.002"},
		Markers:   []string{"DDEAUTO|\\bDDE\\b", "\\\\\\\\d\\s+"},
		Detection: []string{"Hunt markers of DDE / field code dropper", "Map to T1559.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1559.002"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-XLM", Name: "Excel 4.0 XLM macros", Category: "Dropper", Platform: "windows",
		Tactic: "TA0011", Technique: "T1059.005", Severity: "high",
		Summary:   "XLM CALL/EXEC download+run.",
		Detail:    "XLM CALL/EXEC download+run. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Excel 4.0 XLM macros", "# MITRE T1059.005"},
		Markers:   []string{"=\\s*(?:CALL|EXEC|REGISTER)\\(", "Excel\\s*4|XLM|Auto_Open"},
		Detection: []string{"Hunt markers of Excel 4.0 XLM macros", "Map to T1059.005", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1059.005"},
		Tags:      []string{"dropper", "stager"},
	},
	{
		ID: "DR-ONENOTE", Name: "OneNote embedded dropper", Category: "Dropper", Platform: "windows",
		Tactic: "TA0011", Technique: "T1204", Severity: "medium",
		Summary:   "OneNote .one with embedded payload.",
		Detail:    "OneNote .one with embedded payload. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# OneNote embedded dropper", "# MITRE T1204"},
		Markers:   []string{"\\.one\\b", "OneNote"},
		Detection: []string{"Hunt markers of OneNote embedded dropper", "Map to T1204", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1204"},
		Tags:      []string{"dropper", "stager"},
	},
}

// catalogByID returns the entry with the given id, or ok=false.
func catalogByID(id string) (CatalogEntry, bool) {
	for _, e := range catalog {
		if strings.EqualFold(e.ID, id) {
			return e, true
		}
	}
	return CatalogEntry{}, false
}

// categories returns the sorted distinct category set in the catalog.
func categories() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Category != "" && !seen[e.Category] {
			seen[e.Category] = true
			out = append(out, e.Category)
		}
	}
	sort.Strings(out)
	return out
}

// platforms returns the sorted distinct platform set in the catalog.
func platforms() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Platform != "" && !seen[e.Platform] {
			seen[e.Platform] = true
			out = append(out, e.Platform)
		}
	}
	sort.Strings(out)
	return out
}

// searchCatalog matches a free-text query against most text fields.
func searchCatalog(q string) []CatalogEntry {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return nil
	}
	terms := strings.Fields(q)
	var out []CatalogEntry
	for _, e := range catalog {
		hay := strings.ToLower(strings.Join([]string{e.ID, e.Name, e.Category, e.Platform, e.Tactic, e.Technique, e.Summary, e.Detail, strings.Join(e.Commands, " "), strings.Join(e.Tags, " ")}, " "))
		all := true
		for _, t := range terms {
			if !strings.Contains(hay, t) {
				all = false
				break
			}
		}
		if all {
			out = append(out, e)
		}
	}
	return out
}

// filterByCategory returns catalog entries in a category (case-insensitive).
func filterByCategory(cat string) []CatalogEntry {
	var out []CatalogEntry
	for _, e := range catalog {
		if strings.EqualFold(e.Category, cat) {
			out = append(out, e)
		}
	}
	return out
}

// filterByPlatform returns catalog entries for a platform.
func filterByPlatform(p string) []CatalogEntry {
	var out []CatalogEntry
	for _, e := range catalog {
		if strings.EqualFold(e.Platform, p) || strings.EqualFold(e.Platform, "any") || strings.EqualFold(e.Platform, "cross") {
			out = append(out, e)
		}
	}
	return out
}

// severityCounts tallies findings by severity.
func severityCounts(fs []Finding) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[strings.ToLower(f.Severity)]++
	}
	return m
}
