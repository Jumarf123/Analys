/*
  scripts_macros_web_full.yar - ultra-strict/min-FP edition
  Purpose: high-confidence script/web stagers, malicious macro-like script automation and downloader chains.
  Requires external variable: filepath
*/

import "pe"
import "math"

private rule SMW_HELPER_FP_BENIGN_PATH
{
  condition:
    filepath matches /^C:\\Windows\\/i
}

private rule SMW_HELPER_SCRIPT_EXT
{
  condition:
    filepath matches /\.(ps1|psm1|bat|cmd|js|jse|vbs|vbe|hta|wsf|wsh|hta|html|htm)$/i
}

private rule SMW_HELPER_BENIGN_BUNDLED_JS_CONTENT
{
  strings:
    $b1 = "@opentelemetry/api" ascii nocase
    $b2 = "diagnostics_channel" ascii nocase
    $b3 = "NoopTracerProvider" ascii nocase
    $b4 = "SemanticAttributes" ascii nocase
    $b5 = "OpenTelemetry" ascii nocase
    $b6 = "//# sourceMappingURL=" ascii nocase
    $b7 = "Object.defineProperty(exports" ascii nocase
    $b8 = "__webpack_require__" ascii nocase
    $b9 = "exports.__esModule" ascii nocase
  condition:
    2 of ($b*)
}

rule SMW_POWERSHELL_ENCODED_IEX_DOWNLOADER_HIGH : script powershell stager
{
  meta:
    author = "Jumarf"
    confidence = "high"
    description = "PowerShell encoded/base64 execution with IEX/downloader/hidden execution context."
  strings:
    $ps1 = "powershell" ascii wide nocase
    $ps2 = "pwsh" ascii wide nocase
    $enc1 = "-enc" ascii wide nocase
    $enc2 = "-encodedcommand" ascii wide nocase
    $b64 = "FromBase64String" ascii wide nocase
    $iex1 = "IEX" ascii wide nocase
    $iex2 = "Invoke-Expression" ascii wide nocase
    $dl1 = "DownloadString" ascii wide nocase
    $dl2 = "DownloadFile" ascii wide nocase
    $dl3 = "System.Net.WebClient" ascii wide nocase
    $hid1 = "-w hidden" ascii wide nocase
    $hid2 = "WindowStyle Hidden" ascii wide nocase
  condition:
    not pe.is_pe and
    not SMW_HELPER_FP_BENIGN_PATH and
    SMW_HELPER_SCRIPT_EXT and
    1 of ($ps*) and
    (1 of ($enc*) or $b64) and
    1 of ($iex*) and
    (1 of ($dl*) or 1 of ($hid*))
}

rule SMW_JAVASCRIPT_WSCRIPT_BASE64_EXEC_HIGH : script javascript wscript stager
{
  meta:
    author = "Jumarf"
    confidence = "high"
    description = "Windows JS/VBS/HTA base64/eval script execution with WScript.Shell or ActiveX process context."
  strings:
    $eval1 = "eval(atob(" ascii nocase
    $eval2 = "new Function(atob(" ascii nocase
    $eval3 = "decodeURIComponent(escape(atob(" ascii nocase
    $eval4 = "Function(" ascii nocase
    $b64 = "fromCharCode" ascii nocase
    $ax1 = "WScript.Shell" ascii nocase
    $ax2 = "ActiveXObject" ascii nocase
    $run1 = ".Run(" ascii nocase
    $run2 = ".Exec(" ascii nocase
    $cmd1 = "cmd.exe" ascii nocase
    $cmd2 = "powershell" ascii nocase
    $cmd3 = "mshta" ascii nocase
  condition:
    not pe.is_pe and
    not SMW_HELPER_FP_BENIGN_PATH and
    SMW_HELPER_SCRIPT_EXT and
    not SMW_HELPER_BENIGN_BUNDLED_JS_CONTENT and
    (1 of ($eval*) or ($b64 and $eval4)) and
    1 of ($ax*) and
    1 of ($run*) and
    1 of ($cmd*)
}

rule SMW_NODE_CHILD_PROCESS_STAGER_HIGH : script nodejs stager
{
  meta:
    author = "Jumarf"
    confidence = "high"
    description = "Node.js stager that combines child_process execution with obfuscation/downloader or game-cheat delivery context."
  strings:
    $cp1 = "require(`child_process`)" ascii nocase
    $cp2 = "require('child_process')" ascii nocase
    $cp3 = "require(\"child_process\")" ascii nocase
    $exec1 = ".exec(" ascii nocase
    $exec2 = ".spawn(" ascii nocase
    $exec3 = ".execFile(" ascii nocase
    $obf1 = "Buffer.from(" ascii nocase
    $obf2 = "base64" ascii nocase
    $obf3 = "eval(" ascii nocase
    $net1 = "https.get(" ascii nocase
    $net2 = "http.get(" ascii nocase
    $net3 = "createWriteStream" ascii nocase
    $cmd1 = "powershell" ascii nocase
    $cmd2 = "cmd.exe" ascii nocase
    $ctx1 = "minecraft" ascii nocase
    $ctx2 = "javaw.exe" ascii nocase
    $ctx3 = "injector" ascii nocase
    $ctx4 = "loader" ascii nocase
    $ctx5 = "bypass" ascii nocase
    $ctx6 = "clicker" ascii nocase
  condition:
    not pe.is_pe and
    not SMW_HELPER_FP_BENIGN_PATH and
    SMW_HELPER_SCRIPT_EXT and
    not SMW_HELPER_BENIGN_BUNDLED_JS_CONTENT and
    1 of ($cp*) and
    1 of ($exec*) and
    (
      (2 of ($obf*) and 1 of ($cmd*)) or
      (2 of ($net*) and 1 of ($cmd*)) or
      (2 of ($ctx*) and (1 of ($obf*) or 1 of ($net*)))
    )
}

rule SMW_HTA_VBS_DROPPER_HIGH : script hta vbs dropper
{
  meta:
    author = "Jumarf"
    confidence = "high"
    description = "HTA/VBS dropper using ActiveX shell + download + execute chain."
  strings:
    $hta = "<HTA:APPLICATION" ascii nocase
    $vbs1 = "CreateObject(\"WScript.Shell\")" ascii nocase
    $vbs2 = "CreateObject(\"MSXML2.XMLHTTP" ascii nocase
    $vbs3 = "CreateObject(\"ADODB.Stream\")" ascii nocase
    $dl1 = ".Open \"GET\"" ascii nocase
    $dl2 = ".SaveToFile" ascii nocase
    $run1 = ".Run" ascii nocase
    $run2 = ".Exec" ascii nocase
    $exe1 = ".exe" ascii nocase
    $exe2 = "%TEMP%" ascii nocase
  condition:
    not pe.is_pe and
    not SMW_HELPER_FP_BENIGN_PATH and
    SMW_HELPER_SCRIPT_EXT and
    ( $hta or $vbs1 ) and
    1 of ($vbs2, $vbs3) and
    1 of ($dl*) and
    1 of ($run*) and
    1 of ($exe*)
}

rule SMW_BROWSER_CHEAT_PANEL_STAGER_HIGH : web cheat panel stager
{
  meta:
    author = "Jumarf"
    confidence = "high"
    description = "Web/JS cheat panel or loader artifact with game-cheat terms and remote execution/download context."
  strings:
    $game1 = "minecraft" ascii nocase
    $game2 = "hypixel" ascii nocase
    $game3 = "rust" ascii nocase
    $game4 = "fivem" ascii nocase
    $cheat1 = "killaura" ascii nocase
    $cheat2 = "triggerbot" ascii nocase
    $cheat3 = "aimassist" ascii nocase
    $cheat4 = "aim assist" ascii nocase
    $cheat5 = "no recoil" ascii nocase
    $cheat6 = "autoclicker" ascii nocase
    $act1 = "download loader" ascii nocase
    $act2 = "inject dll" ascii nocase
    $act3 = "manual map" ascii nocase
    $act4 = "launch cheat" ascii nocase
    $act5 = "bypass screenshare" ascii nocase
  condition:
    not pe.is_pe and
    not SMW_HELPER_FP_BENIGN_PATH and
    SMW_HELPER_SCRIPT_EXT and
    1 of ($game*) and
    1 of ($cheat*) and
    1 of ($act*)
}
