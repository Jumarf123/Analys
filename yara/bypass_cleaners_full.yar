/*
  bypass_cleaners_full.yar - balanced FP-reduced v2

  Scope:
    Screenshare/anti-forensics cleaners, AMSI/Defender tamper, anti-capture bypass,
    anticheat service tamper, hosts/license patch artifacts.

  FP fixes:
    - Does not match chatapp.exe / Code.exe / Windows shell32/wininet/System32 DLLs.
    - Does not match Program Files, Windows, .NET, VS Code, chatapp, node_modules by generic strings.
    - PE rules require suspicious user path or strong cheat/bypass context.
*/

import "pe"

private rule BYP2_HELPER_SUSPICIOUS_USER_PATH
{
  condition:
    filepath matches /[\\\/](Downloads|Desktop|Documents|AppData[\\\/]Local[\\\/]Temp|AppData[\\\/]Roaming[\\\/]\.minecraft|cheat|hack|cleaner|bypass|screenshare|ss|trace|amcache|prefetch|journal|bam|shellbag|selfdestruct|self-destruct)[\\\/]/i
}

private rule BYP2_HELPER_BENIGN_PLATFORM_PATH
{
  condition:
    (
      filepath matches /[\\\/]System\.(Runtime|Web|Xml|Data|Core|Management|Private).*\.dll$/i
    )
}

private rule BYP2_HELPER_TEXT_SCRIPT_EXT
{
  condition:
    filepath matches /\.(ps1|psm1|bat|cmd|js|jse|vbs|vbe|hta|py|txt|json|cfg|ini)$/i
}

private rule BYP2_HELPER_PE_EXT
{
  condition:
    filepath matches /\.(exe|dll)$/i
}

private rule BYP2_HELPER_TRACE_TARGETS
{
  strings:
    $t1 = "Amcache" ascii wide nocase
    $t2 = "ShimCache" ascii wide nocase
    $t3 = "AppCompatCache" ascii wide nocase
    $t4 = "Prefetch" ascii wide nocase
    $t5 = "UserAssist" ascii wide nocase
    $t6 = "BAM" ascii wide nocase
    $t7 = "DAM" ascii wide nocase
    $t8 = "SRUDB" ascii wide nocase
    $t9 = "USN Journal" ascii wide nocase
    $t10 = "JournalTrace" ascii wide nocase
    $t11 = "ShellBags" ascii wide nocase
    $t12 = "RecentDocs" ascii wide nocase
    $t13 = "JumpLists" ascii wide nocase
    $t14 = "ActivitiesCache" ascii wide nocase
    $t15 = "Windows Timeline" ascii wide nocase
  condition:
    3 of them
}

private rule BYP2_HELPER_CLEAN_ACTIONS
{
  strings:
    $a1 = "wevtutil cl" ascii wide nocase
    $a2 = "Clear-EventLog" ascii wide nocase
    $a3 = "Remove-Item" ascii wide nocase
    $a4 = "del /f /q" ascii wide nocase
    $a5 = "reg delete" ascii wide nocase
    $a6 = "fsutil usn deletejournal" ascii wide nocase
    $a7 = "Clear-RecycleBin" ascii wide nocase
    $a8 = "DeleteValue" ascii wide nocase
    $a9 = "RegDelete" ascii wide nocase
    $a10 = "Remove-ItemProperty" ascii wide nocase
  condition:
    2 of them
}

rule BYP2_FORENSIC_TRACE_CLEANER_SCRIPT_HIGH : bypass cleaner traces script
{
  meta:
    author = "Jumarf"
    category = "trace_cleaner"
    confidence = "high"
    description = "Script that targets multiple Windows forensic traces and performs deletion/clearing actions."
  condition:
    not BYP2_HELPER_BENIGN_PLATFORM_PATH and
    not pe.is_pe and
    BYP2_HELPER_TEXT_SCRIPT_EXT and
    BYP2_HELPER_TRACE_TARGETS and
    BYP2_HELPER_CLEAN_ACTIONS
}

rule BYP2_FORENSIC_TRACE_CLEANER_PE_MED : bypass cleaner traces pe
{
  meta:
    author = "Jumarf"
    category = "trace_cleaner"
    confidence = "medium"
    description = "PE trace cleaner/screenshare cleaner with multiple forensic trace targets and cleaner context."
  strings:
    $ctx1 = "trace cleaner" ascii wide nocase
    $ctx2 = "screenshare cleaner" ascii wide nocase
    $ctx3 = "ss cleaner" ascii wide nocase
    $ctx4 = "clear traces" ascii wide nocase
    $ctx5 = "delete traces" ascii wide nocase
    $ctx6 = "self destruct" ascii wide nocase
    $ctx7 = "self-destruct" ascii wide nocase
  condition:
    pe.is_pe and
    not BYP2_HELPER_BENIGN_PLATFORM_PATH and
    BYP2_HELPER_SUSPICIOUS_USER_PATH and
    BYP2_HELPER_TRACE_TARGETS and
    1 of ($ctx*)
}

rule BYP2_AMSI_DEFENDER_TAMPER_SCRIPT_HIGH : bypass amsi defender script
{
  meta:
    author = "Jumarf"
    category = "security_tamper"
    confidence = "high"
    description = "PowerShell AMSI/Defender tamper script."
  strings:
    $amsi1 = "AmsiUtils" ascii wide nocase
    $amsi2 = "amsiInitFailed" ascii wide nocase
    $amsi3 = "AmsiScanBuffer" ascii wide nocase
    $amsi4 = "System.Management.Automation.Amsi" ascii wide nocase
    $def1 = "Set-MpPreference" ascii wide nocase
    $def2 = "Add-MpPreference" ascii wide nocase
    $def3 = "DisableRealtimeMonitoring" ascii wide nocase
    $def4 = "DisableBehaviorMonitoring" ascii wide nocase
    $obf1 = "FromBase64String" ascii wide nocase
    $obf2 = "Reflection" ascii wide nocase
    $obf3 = "NonPublic,Static" ascii wide nocase
    $exec1 = "IEX" ascii wide nocase
    $exec2 = "Invoke-Expression" ascii wide nocase
  condition:
    not BYP2_HELPER_BENIGN_PLATFORM_PATH and
    not pe.is_pe and
    filepath matches /\.(ps1|psm1|bat|cmd|txt)$/i and
    ((2 of ($amsi*) and 1 of ($obf*) and 1 of ($exec*)) or (2 of ($def*) and 1 of ($exec*, $obf*)))
}

rule BYP2_HOSTS_LICENSE_PATCH_SCRIPT_MED : bypass license patch hosts
{
  meta:
    author = "Jumarf"
    category = "license_patch"
    confidence = "medium"
    description = "Hosts/proxy license or HWID patch artifact with explicit redirect and cheat/license context."
  strings:
    $h1 = "127.0.0.1 api.github.com" ascii wide nocase
    $h2 = "127.0.0.1" ascii wide nocase
    $h3 = "hosts" ascii wide nocase
    $c1 = "HWID" ascii wide nocase
    $c2 = "license" ascii wide nocase
    $c3 = "KeyAuth" ascii wide nocase
    $c4 = "bypass" ascii wide nocase
    $c5 = "clicker" ascii wide nocase
    $c6 = "loader" ascii wide nocase
    $a1 = "Run as administrator" ascii wide nocase
    $a2 = "flask" ascii wide nocase
    $a3 = "server.py" ascii wide nocase
  condition:
    not BYP2_HELPER_BENIGN_PLATFORM_PATH and
    not pe.is_pe and
    filepath matches /\.(bat|cmd|ps1|py|txt|json|cfg)$/i and
    (($h1 and 2 of ($c*)) or ($h2 and $h3 and 3 of ($c*) and 1 of ($a*)))
}

rule BYP2_ANTICHEAT_SERVICE_TAMPER_SCRIPT_MED : bypass anticheat service
{
  meta:
    author = "Jumarf"
    category = "anticheat_tamper"
    confidence = "medium"
    description = "Script that disables/stops/removes anticheat services with tamper context."
  strings:
    $svc1 = "sc stop" ascii wide nocase
    $svc2 = "sc delete" ascii wide nocase
    $svc3 = "Stop-Service" ascii wide nocase
    $svc4 = "Set-Service" ascii wide nocase
    $ac1 = "EasyAntiCheat" ascii wide nocase
    $ac2 = "BattlEye" ascii wide nocase
    $ac3 = "BEService" ascii wide nocase
    $ac4 = "EAC" ascii wide nocase
    $ctx1 = "bypass" ascii wide nocase
    $ctx2 = "disable" ascii wide nocase
    $ctx3 = "tamper" ascii wide nocase
  condition:
    not BYP2_HELPER_BENIGN_PLATFORM_PATH and
    not pe.is_pe and
    filepath matches /\.(bat|cmd|ps1|txt)$/i and
    1 of ($svc*) and 1 of ($ac*) and 1 of ($ctx*)
}

rule BYP2_SCREENSHARE_TOOL_ARTIFACT_MED : bypass screenshare tool artifact
{
  meta:
    author = "Jumarf"
    category = "screenshare_bypass"
    confidence = "medium"
    description = "Explicit screenshare bypass/cleanup terms with multiple SS tool contexts."
  strings:
    $ss1 = "screenshare" ascii wide nocase
    $ss2 = "screen share" ascii wide nocase
    $ss3 = "SS tool" ascii wide nocase
    $ss4 = "AnyDesk" ascii wide nocase
    $ss5 = "obs64.exe" ascii wide nocase
    $ss6 = "graphics-hook64.dll" ascii wide nocase
    $b1 = "bypass" ascii wide nocase
    $b2 = "hide from" ascii wide nocase
    $b3 = "self destruct" ascii wide nocase
    $b4 = "self-destruct" ascii wide nocase
    $b5 = "clean traces" ascii wide nocase
    $b6 = "panic button" ascii wide nocase
  condition:
    not BYP2_HELPER_BENIGN_PLATFORM_PATH and
    (
      (not pe.is_pe and BYP2_HELPER_TEXT_SCRIPT_EXT and 2 of ($ss*) and 2 of ($b*)) or
      (pe.is_pe and BYP2_HELPER_SUSPICIOUS_USER_PATH and 2 of ($ss*) and 2 of ($b*))
    )
}

rule BYP2_UAC_BYPASS_SCRIPT_MED : bypass uac registry script
{
  meta:
    author = "Jumarf"
    category = "uac_bypass"
    confidence = "medium"
    description = "Script-style UAC bypass registry hijack artifact with execution context."
  strings:
    $u1 = "fodhelper.exe" ascii wide nocase
    $u2 = "computerdefaults.exe" ascii wide nocase
    $u3 = "sdclt.exe" ascii wide nocase
    $u4 = "DelegateExecute" ascii wide nocase
    $u5 = "ms-settings\\Shell\\Open\\command" ascii wide nocase
    $r1 = "reg add" ascii wide nocase
    $r2 = "New-ItemProperty" ascii wide nocase
    $r3 = "Set-ItemProperty" ascii wide nocase
    $e1 = "powershell" ascii wide nocase
    $e2 = "cmd.exe" ascii wide nocase
  condition:
    not BYP2_HELPER_BENIGN_PLATFORM_PATH and
    not pe.is_pe and
    filepath matches /\.(bat|cmd|ps1|txt)$/i and
    2 of ($u*) and 1 of ($r*) and 1 of ($e*)
}
