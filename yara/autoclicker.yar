/*
  autoclicker.yar - MIN-FP edition
  Purpose: High-confidence auto-clicker detection with strong FP guards.

  Requires external variable:
    filepath = full Windows path passed by scanner

  Design:
    - No detection on SendInput/mouse_event alone.
    - No detection in Windows/Program Files/ProgramData package/runtime paths from the FP report.
    - Focuses on explicit autoclicker product/UI/config/script evidence.
*/

import "pe"

private rule ACLK_MINFP_BENIGN_PATH
{
  condition:
    filepath matches /\.(yar|yara)$/i
}

private rule ACLK_MINFP_PE_INPUT_API_PAIR
{
  condition:
    pe.is_pe and
    (
      pe.imports(/user32\.dll/i, /SendInput/) > 0 or
      pe.imports(/user32\.dll/i, /mouse_event/) > 0 or
      pe.imports(/user32\.dll/i, /keybd_event/) > 0
    ) and
    (
      pe.imports(/user32\.dll/i, /GetAsyncKeyState/) > 0 or
      pe.imports(/user32\.dll/i, /GetKeyState/) > 0 or
      pe.imports(/user32\.dll/i, /RegisterHotKey/) > 0 or
      pe.imports(/user32\.dll/i, /SetCursorPos/) > 0
    )
}

private rule ACLK_MINFP_SUSPICIOUS_USER_PATH
{
  condition:
    filepath matches /\\(Downloads|Desktop|Temp)\\/i or
    filepath matches /\\AppData\\(Local|Roaming)\\/i or
    filepath matches /\\Documents\\(cheat|macro|click|minecraft|rust|fivem|ss|tools)\\/i or
    filepath matches /(auto[-_ ]?clicker|autoclicker|opautoclicker|clicker|cps|jitter|butterfly)/i
}

rule ACLK_KNOWN_PUBLIC_AUTOCLICKER_HIGH : autoclicker high
{
  meta:
    author = "Jumarf"
    category = "autoclicker"
    confidence = "high"
    description = "Known public autoclicker identity plus UI/config evidence. Min-FP guarded."
    requires = "external filepath"

  strings:
    $name1 = "OP Auto Clicker" ascii wide nocase
    $name2 = "OPAutoClicker" ascii wide nocase
    $name3 = "Orphamiel" ascii wide nocase
    $name4 = "GS Auto Clicker" ascii wide nocase
    $name5 = "Speed AutoClicker" ascii wide nocase
    $name6 = "Max Auto Clicker" ascii wide nocase
    $name7 = "MurGee Auto Clicker" ascii wide nocase
    $name8 = "Free Auto Clicker" ascii wide nocase
    $name9 = "Fast Mouse Clicker" ascii wide nocase
    $name10 = "Auto Mouse Click" ascii wide nocase

    $ui1 = "Click Interval" ascii wide nocase
    $ui2 = "Click Repeat" ascii wide nocase
    $ui3 = "Repeat until stopped" ascii wide nocase
    $ui4 = "Mouse Button" ascii wide nocase
    $ui5 = "Click Type" ascii wide nocase
    $ui6 = "Current Cursor Position" ascii wide nocase
    $ui7 = "Pick Location" ascii wide nocase
    $ui8 = "Start/Stop" ascii wide nocase

  condition:
    not ACLK_MINFP_BENIGN_PATH and
    pe.is_pe and filesize <= 100MB and
    1 of ($name*) and
    (2 of ($ui*) or ACLK_MINFP_PE_INPUT_API_PAIR or filepath matches /(auto[-_ ]?clicker|autoclicker|opautoclicker)/i)
}

rule ACLK_FILENAME_PLUS_CLASSIC_UI_AND_INPUT_HIGH : autoclicker high
{
  meta:
    author = "Jumarf"
    category = "autoclicker"
    confidence = "high"
    description = "Executable with autoclicker/clicker filename plus classic click interval/repeat UI and input automation."
    requires = "external filepath"

  strings:
    $ui1 = "Click Interval" ascii wide nocase
    $ui2 = "Time Interval" ascii wide nocase
    $ui3 = "Interval between clicks" ascii wide nocase
    $ui4 = "Click Repeat" ascii wide nocase
    $ui5 = "Repeat until stopped" ascii wide nocase
    $ui6 = "Number of clicks" ascii wide nocase
    $ui7 = "Mouse Button" ascii wide nocase
    $ui8 = "Left Click" ascii wide nocase
    $ui9 = "Right Click" ascii wide nocase
    $ui10 = "Current Cursor Position" ascii wide nocase
    $ui11 = "Pick Location" ascii wide nocase

  condition:
    not ACLK_MINFP_BENIGN_PATH and
    pe.is_pe and filesize <= 100MB and
    filepath matches /(auto[-_ ]?clicker|autoclicker|opautoclicker|clicker)/i and
    3 of ($ui*) and
    (ACLK_MINFP_PE_INPUT_API_PAIR or 5 of ($ui*))
}

rule ACLK_MINECRAFT_CPS_AUTOCLICKER_HIGH : autoclicker minecraft cps high
{
  meta:
    author = "Jumarf"
    category = "minecraft_autoclicker"
    confidence = "high"
    description = "Minecraft CPS/clicker with explicit CPS/clicker UI and input automation."
    requires = "external filepath"

  strings:
    $mc1 = "minecraft" ascii wide nocase
    $mc2 = "javaw.exe" ascii wide nocase
    $mc3 = "hypixel" ascii wide nocase
    $mc4 = "lunar client" ascii wide nocase
    $mc5 = "badlion" ascii wide nocase

    $c1 = "min cps" ascii wide nocase
    $c2 = "max cps" ascii wide nocase
    $c3 = "left clicker" ascii wide nocase
    $c4 = "right clicker" ascii wide nocase
    $c5 = "autoclicker" ascii wide nocase
    $c6 = "auto clicker" ascii wide nocase
    $c7 = "jitter click" ascii wide nocase
    $c8 = "butterfly click" ascii wide nocase
    $c9 = "blockhit" ascii wide nocase
    $c10 = "click interval" ascii wide nocase

  condition:
    not ACLK_MINFP_BENIGN_PATH and
    filesize <= 100MB and
    1 of ($mc*) and
    2 of ($c*) and
    (
      (pe.is_pe and ACLK_MINFP_PE_INPUT_API_PAIR) or
      filepath matches /\.(ahk|ahk2|au3|lua|py|pyw|json|cfg|ini|xml)$/i
    )
}

rule ACLK_AHK_AUTOCLICKER_SCRIPT_HIGH : autoclicker ahk script high
{
  meta:
    author = "Jumarf"
    category = "script_autoclicker"
    confidence = "high"
    description = "AutoHotkey autoclicker script: hotkey/timer loop plus mouse click automation plus clicker/CPS context."
    requires = "external filepath"

  strings:
    $ahk1 = "#NoEnv" ascii nocase
    $ahk2 = "SetTimer" ascii nocase
    $ahk3 = "Hotkey," ascii nocase
    $ahk4 = "A_TickCount" ascii nocase
    $input1 = "Click" ascii nocase fullword
    $input2 = "MouseClick" ascii nocase
    $input3 = "SendInput" ascii nocase
    $ctx1 = "autoclicker" ascii nocase
    $ctx2 = "auto clicker" ascii nocase
    $ctx3 = "cps" ascii nocase fullword
    $ctx4 = "left clicker" ascii nocase
    $ctx5 = "right clicker" ascii nocase
    $ctx6 = "minecraft" ascii nocase

  condition:
    not ACLK_MINFP_BENIGN_PATH and
    filepath matches /\.(ahk|ahk2)$/i and filesize <= 2MB and
    1 of ($ahk*) and 1 of ($input*) and 1 of ($ctx*)
}

rule ACLK_PYTHON_AUTOCLICKER_SCRIPT_HIGH : autoclicker python script high
{
  meta:
    author = "Jumarf"
    category = "script_autoclicker"
    confidence = "high"
    description = "Python autoclicker script using pyautogui/pynput/mouse plus clicker/CPS context."
    requires = "external filepath"

  strings:
    $lib1 = "pyautogui.click" ascii nocase
    $lib2 = "mouse.click" ascii nocase
    $lib3 = "pynput.mouse" ascii nocase
    $lib4 = "Button.left" ascii nocase
    $loop1 = "time.sleep" ascii nocase
    $loop2 = "keyboard.add_hotkey" ascii nocase
    $ctx1 = "autoclicker" ascii nocase
    $ctx2 = "auto clicker" ascii nocase
    $ctx3 = "cps" ascii nocase fullword
    $ctx4 = "click interval" ascii nocase
    $ctx5 = "minecraft" ascii nocase

  condition:
    not ACLK_MINFP_BENIGN_PATH and
    filepath matches /\.(py|pyw)$/i and filesize <= 2MB and
    1 of ($lib*) and 1 of ($loop*) and 1 of ($ctx*)
}
