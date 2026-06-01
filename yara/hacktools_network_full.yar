/*
  Generated defensive YARA/YARA-X compatible rules.
  Notes: filepath-based rules require external variable filepath.
*/

import "pe"


private rule HACKTOOLS_NETWORK_HELPER_FP_CONFIRMED_FALSE_PATH {
  condition:
    filepath matches /\.(yar|yara)$/i
}

/*
  hacktools_network_full.yar
  Memory editors, driver mappers, debug/hack tools, network lag/simulation utilities.
*/

private rule HTOOL2_HELPER_FP_BENIGN_VENDOR_PATH {
  condition:
    filepath matches /^C:\\Windows\\/i or
    filepath matches /^C:\\Program Files( \(x86\))?\\(Microsoft|Google|Yandex|Steam|AMD|Mozilla Firefox|nodejs|Git|PowerShell|WindowsApps|Kaspersky Lab|Java|Common Files|Microsoft Office|chatapp|OBS Studio|Epic Games|EasyAntiCheat|EasyAntiCheat_EOS|AntiCheatExpert|BattlEye|Adobe|Glary|Everything|MongoDB|MySQL|WinRAR|Notepad\+\+)\\/i or
    filepath matches /^C:\\ProgramData\\(Kaspersky Lab|Epic|Microsoft)\\/i
}

rule HTOOL2_CHEAT_ENGINE_HIGH : hacktool cheatengine pe {
  meta:
    author = "Jumarf"
    category = "hacktool"
    confidence = "high"
    description = "Cheat Engine executable/library markers. FP-reduced: requires CE-specific strings, not generic anti-cheat wording."
  strings:
    $c1 = "Cheat Engine" ascii wide nocase
    $c2 = "cheatengine" ascii wide nocase
    $c3 = "DBKKernel" ascii wide nocase
    $c4 = "vehdebug" ascii wide nocase
    $c5 = "CEServer" ascii wide nocase
    $c6 = "TMemoryBrowser" ascii wide nocase
    $c7 = "TFoundCodeDialog" ascii wide nocase
    $c8 = "cheatengine-x86_64" ascii wide nocase
  condition:
    not HACKTOOLS_NETWORK_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and not HTOOL2_HELPER_FP_BENIGN_VENDOR_PATH and
          1 of ($c1, $c2, $c8) and 1 of ($c3, $c4, $c5, $c6, $c7)
    )
}

rule HTOOL2_MEMORY_EDITOR_SCANNER_MED : hacktool memory_editor pe {
  meta:
    author = "Jumarf"
    category = "hacktool"
    confidence = "medium"
    description = "Generic memory editor/scanner with process memory APIs."
  strings:
    $m1 = "memory scanner" ascii wide nocase
    $m2 = "memory editor" ascii wide nocase
    $m3 = "scan value" ascii wide nocase
    $m4 = "first scan" ascii wide nocase
    $m5 = "next scan" ascii wide nocase
    $m6 = "freeze value" ascii wide nocase
    $m7 = "pointer scan" ascii wide nocase
    $m8 = "process list" ascii wide nocase
  condition:
    not HACKTOOLS_NETWORK_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and 3 of ($m*) and pe.imports(/kernel32\.dll/i, /(OpenProcess|ReadProcessMemory|WriteProcessMemory)/) >= 1
    )
}

rule HTOOL2_DRIVER_MAPPER_HIGH : hacktool driver_mapper pe {
  meta:
    author = "Jumarf"
    category = "hacktool"
    confidence = "high"
    description = "Kernel driver mapper/service loader markers. FP-reduced: service APIs and .sys alone no longer match system/anticheat files."
  strings:
    $s1 = "kdmapper" ascii wide nocase
    $s2 = "iqvw64e.sys" ascii wide nocase
    $s3 = "NalDrv" ascii wide nocase
    $s4 = "MapDriver" ascii wide nocase
        $g1 = "CreateService" ascii wide nocase
    $g2 = "StartService" ascii wide nocase
    $g3 = ".sys" ascii wide nocase
    $g4 = "DeviceIoControl" ascii wide nocase
  condition:
    not HACKTOOLS_NETWORK_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and not HTOOL2_HELPER_FP_BENIGN_VENDOR_PATH and
          (1 of ($s1, $s2, $s3, $s4) and 1 of ($g*))
    )
}

rule HTOOL2_NETWORK_LAG_SWITCH_MED : hacktool network lag pe {
  meta:
    author = "Jumarf"
    category = "hacktool_network"
    confidence = "medium"
    description = "Lag switch / network manipulation tool indicators."
  strings:
    $n1 = "lag switch" ascii wide nocase
    $n2 = "lagswitch" ascii wide nocase
    $n3 = "netlimiter" ascii wide nocase
    $n4 = "clumsy" ascii wide nocase fullword
    $n5 = "packet loss" ascii wide nocase
    $n6 = "drop packets" ascii wide nocase
    $n7 = "latency" ascii wide nocase
    $n8 = "WinDivert" ascii wide nocase
    $n9 = "WinPcap" ascii wide nocase
    $n10 = "Npcap" ascii wide nocase
  condition:
    not HACKTOOLS_NETWORK_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and (1 of ($n1, $n2, $n3, $n4) and 2 of ($n5, $n6, $n7, $n8, $n9, $n10))
    )
}

rule HTOOL2_DEBUGGER_RE_TOOL_LOW : hacktool debugger reverse pe {
  meta:
    author = "Jumarf"
    category = "hacktool"
    confidence = "low"
    description = "Debugger/reverse-engineering tool markers. Legit tools possible."
  strings:
    $r1 = "x64dbg" ascii wide nocase
    $r2 = "x32dbg" ascii wide nocase
    $r3 = "OllyDbg" ascii wide nocase
    $r4 = "IDA Pro" ascii wide nocase
    $r5 = "Ghidra" ascii wide nocase
    $r6 = "ScyllaHide" ascii wide nocase
    $r7 = "TitanHide" ascii wide nocase
    $r8 = "debugger" ascii wide nocase
  condition:
    not HACKTOOLS_NETWORK_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and 2 of ($r*)
    )
}

rule HTOOL2_MOUSE_KEYBOARD_MACRO_UTILITY_MED : hacktool macro input pe {
  meta:
    author = "Jumarf"
    category = "hacktool_macro"
    confidence = "medium"
    description = "Generic mouse/keyboard macro utility. Separate from Minecraft clicker rules."
  strings:
    $m1 = "macro recorder" ascii wide nocase
    $m2 = "keyboard macro" ascii wide nocase
    $m3 = "mouse macro" ascii wide nocase
    $m4 = "record actions" ascii wide nocase
    $m5 = "playback" ascii wide nocase
    $m6 = "hotkey" ascii wide nocase
    $m7 = "repeat" ascii wide nocase fullword
  condition:
    not HACKTOOLS_NETWORK_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and 4 of ($m*) and pe.imports(/user32\.dll/i, /(SendInput|mouse_event|keybd_event|SetWindowsHookExA|SetWindowsHookExW)/) > 0
    )
}

rule HTOOL2_PACKET_CAPTURE_INJECT_TOOL_LOW : hacktool packet pe {
  meta:
    author = "Jumarf"
    category = "hacktool_network"
    confidence = "low"
    description = "Packet capture/injection library/tool markers. Legit tools possible."
  strings:
    $p1 = "pcap_open_live" ascii wide nocase
    $p2 = "pcap_sendpacket" ascii wide nocase
    $p3 = "WinDivertOpen" ascii wide nocase
    $p4 = "WinDivertSend" ascii wide nocase
    $p5 = "packet injection" ascii wide nocase
    $p6 = "raw socket" ascii wide nocase
  condition:
    not HACKTOOLS_NETWORK_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and 1 of ($p3, $p4, $p5) and 1 of ($p1, $p2, $p6)
    )
}

