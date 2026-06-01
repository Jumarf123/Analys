/*
  game_macros.yar - MIN-FP edition
  Purpose: High-confidence game macro detection only.

  Requires external variable:
    filepath = full Windows path passed by scanner

  Design:
    - No Office/VBA/XLM macros.
    - No generic "macro" / "SendInput" / "rust" detections.
    - Excludes Windows/Program Files/ProgramData/app caches/dev runtimes from the FP report.
    - Detects only explicit game macro/recoil/rapid-fire/click profile/script/tool evidence.
*/

import "pe"

private rule GMAC_MINFP_BENIGN_PATH
{
  condition:
    filepath matches /\.(yar|yara)$/i
}

private rule GMAC_MINFP_PE_INPUT_API_PAIR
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

private rule GMAC_MINFP_SCRIPT_OR_PROFILE_EXT
{
  condition:
    filepath matches /\.(ahk|ahk2|au3|lua|luac|py|pyw|json|xml|ini|cfg|lgs|lgp|rmp|synapse3|cueprofile)$/i
}

rule GMAC_KNOWN_GAME_MACRO_TOOL_HIGH : game_macro high
{
  meta:
    author = "Jumarf"
    category = "game_macro"
    confidence = "high"
    description = "Known macro tool identity with explicit gaming/recoil/clicker context. Min-FP guarded."
    requires = "external filepath"

  strings:
    $tool1 = "MacroGamer" ascii wide nocase
    $tool2 = "Pulover's Macro Creator" ascii wide nocase
    $tool3 = "TinyTask" ascii wide nocase
    $tool4 = "Jitbit Macro Recorder" ascii wide nocase
    $tool5 = "Mini Mouse Macro" ascii wide nocase
    $tool6 = "Mouse Recorder Pro" ascii wide nocase
    $tool7 = "Clickermann" ascii wide nocase

    $game1 = "minecraft" ascii wide nocase
    $game2 = "javaw.exe" ascii wide nocase
    $game3 = "hypixel" ascii wide nocase
    $game4 = "fivem" ascii wide nocase
    $game5 = "gta5.exe" ascii wide nocase
    $game6 = "rustclient.exe" ascii wide nocase
    $game7 = "rust recoil" ascii wide nocase

    $macro1 = "rapid fire" ascii wide nocase
    $macro2 = "no recoil" ascii wide nocase
    $macro3 = "recoil macro" ascii wide nocase
    $macro4 = "spray control" ascii wide nocase
    $macro5 = "left clicker" ascii wide nocase
    $macro6 = "right clicker" ascii wide nocase
    $macro7 = "cps" ascii wide nocase fullword

  condition:
    not GMAC_MINFP_BENIGN_PATH and
    filesize <= 100MB and
    1 of ($tool*) and
    (1 of ($game*) or 2 of ($macro*))
}

rule GMAC_MINECRAFT_CPS_CLICK_MACRO_HIGH : game_macro minecraft high
{
  meta:
    author = "Jumarf"
    category = "minecraft_macro"
    confidence = "high"
    description = "Minecraft CPS/click/keybind macro with explicit Minecraft and click automation evidence."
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
    $c5 = "click interval" ascii wide nocase
    $c6 = "click repeat" ascii wide nocase
    $c7 = "jitter click" ascii wide nocase
    $c8 = "butterfly click" ascii wide nocase
    $c9 = "blockhit" ascii wide nocase
    $c10 = "auto clicker" ascii wide nocase

  condition:
    not GMAC_MINFP_BENIGN_PATH and
    filesize <= 100MB and
    1 of ($mc*) and
    2 of ($c*) and
    ((pe.is_pe and GMAC_MINFP_PE_INPUT_API_PAIR) or GMAC_MINFP_SCRIPT_OR_PROFILE_EXT)
}

rule GMAC_RUST_RECOIL_RAPIDFIRE_HIGH : game_macro rust high
{
  meta:
    author = "Jumarf"
    category = "rust_macro"
    confidence = "high"
    description = "Rust recoil/rapid-fire macro with weapon-specific recoil terms and input automation/script context."
    requires = "external filepath"

  strings:
    $rust1 = "rustclient.exe" ascii wide nocase
    $rust2 = "rust recoil" ascii wide nocase
    $rust3 = "rust script" ascii wide nocase

    $weapon1 = "ak recoil" ascii wide nocase
    $weapon2 = "ak47 recoil" ascii wide nocase
    $weapon3 = "lr300 recoil" ascii wide nocase
    $weapon4 = "mp5 recoil" ascii wide nocase
    $weapon5 = "tommy recoil" ascii wide nocase
    $weapon6 = "thompson recoil" ascii wide nocase
    $weapon7 = "custom smg recoil" ascii wide nocase

    $macro1 = "no recoil" ascii wide nocase
    $macro2 = "recoil macro" ascii wide nocase
    $macro3 = "spray control" ascii wide nocase
    $macro4 = "recoil compensation" ascii wide nocase
    $macro5 = "rapid fire" ascii wide nocase
    $macro6 = "MoveMouseRelative" ascii wide

  condition:
    not GMAC_MINFP_BENIGN_PATH and
    filesize <= 100MB and
    (1 of ($rust*) or 2 of ($weapon*)) and
    2 of ($macro*) and
    ((pe.is_pe and GMAC_MINFP_PE_INPUT_API_PAIR) or GMAC_MINFP_SCRIPT_OR_PROFILE_EXT)
}

rule GMAC_FIVEM_GTA_WEAPON_MACRO_HIGH : game_macro fivem gta high
{
  meta:
    author = "Jumarf"
    category = "fivem_macro"
    confidence = "high"
    description = "FiveM/GTA weapon macro with rapid-fire/recoil/trigger context and input automation/script evidence."
    requires = "external filepath"

  strings:
    $game1 = "fivem" ascii wide nocase
    $game2 = "CitizenFX" ascii wide nocase
    $game3 = "GTA5.exe" ascii wide nocase

    $macro1 = "rapid fire" ascii wide nocase
    $macro2 = "no recoil" ascii wide nocase
    $macro3 = "recoil macro" ascii wide nocase
    $macro4 = "weapon macro" ascii wide nocase
    $macro5 = "trigger macro" ascii wide nocase
    $macro6 = "shooting macro" ascii wide nocase

  condition:
    not GMAC_MINFP_BENIGN_PATH and
    filesize <= 100MB and
    1 of ($game*) and 2 of ($macro*) and
    ((pe.is_pe and GMAC_MINFP_PE_INPUT_API_PAIR) or GMAC_MINFP_SCRIPT_OR_PROFILE_EXT)
}

rule GMAC_LOGITECH_LUA_RECOIL_SCRIPT_HIGH : game_macro logitech lua high
{
  meta:
    author = "Jumarf"
    category = "hardware_macro"
    confidence = "high"
    description = "Logitech Lua game macro/recoil script with OnEvent plus mouse movement/button automation."
    requires = "external filepath"

  strings:
    $lua1 = "function OnEvent" ascii nocase
    $lua2 = "EnablePrimaryMouseButtonEvents" ascii nocase
    $lua3 = "MoveMouseRelative" ascii nocase
    $lua4 = "PressMouseButton" ascii nocase
    $lua5 = "ReleaseMouseButton" ascii nocase
    $lua6 = "Sleep(" ascii nocase

    $ctx1 = "no recoil" ascii nocase
    $ctx2 = "recoil" ascii nocase fullword
    $ctx3 = "rapid fire" ascii nocase
    $ctx4 = "rust" ascii nocase fullword
    $ctx5 = "fivem" ascii nocase
    $ctx6 = "minecraft" ascii nocase

  condition:
    not GMAC_MINFP_BENIGN_PATH and
    filepath matches /\.(lua|luac)$/i and filesize <= 2MB and
    $lua1 and 2 of ($lua2,$lua3,$lua4,$lua5,$lua6) and 1 of ($ctx*)
}

rule GMAC_AHK_GAME_MACRO_SCRIPT_HIGH : game_macro ahk high
{
  meta:
    author = "Jumarf"
    category = "script_game_macro"
    confidence = "high"
    description = "AHK game macro script with game/recoil/click context and input loop/hotkey automation."
    requires = "external filepath"

  strings:
    $ahk1 = "#NoEnv" ascii nocase
    $ahk2 = "SetTimer" ascii nocase
    $ahk3 = "Hotkey," ascii nocase
    $ahk4 = "GetKeyState" ascii nocase
    $in1 = "SendInput" ascii nocase
    $in2 = "MouseMove" ascii nocase
    $in3 = "MouseClick" ascii nocase
    $in4 = "Click" ascii nocase fullword
    $ctx1 = "minecraft" ascii nocase
    $ctx2 = "fivem" ascii nocase
    $ctx3 = "rust" ascii nocase fullword
    $ctx4 = "no recoil" ascii nocase
    $ctx5 = "rapid fire" ascii nocase
    $ctx6 = "cps" ascii nocase fullword

  condition:
    not GMAC_MINFP_BENIGN_PATH and
    filepath matches /\.(ahk|ahk2)$/i and filesize <= 2MB and
    1 of ($ahk*) and 1 of ($in*) and 1 of ($ctx*)
}

rule GMAC_PYTHON_GAME_MACRO_SCRIPT_HIGH : game_macro python high
{
  meta:
    author = "Jumarf"
    category = "script_game_macro"
    confidence = "high"
    description = "Python game macro script with pyautogui/pynput/mouse and explicit game macro context."
    requires = "external filepath"

  strings:
    $lib1 = "pyautogui" ascii nocase
    $lib2 = "pynput" ascii nocase
    $lib3 = "mouse.click" ascii nocase
    $lib4 = "keyboard.add_hotkey" ascii nocase
    $lib5 = "win32api.mouse_event" ascii nocase
    $ctx1 = "minecraft" ascii nocase
    $ctx2 = "fivem" ascii nocase
    $ctx3 = "rust" ascii nocase fullword
    $ctx4 = "no recoil" ascii nocase
    $ctx5 = "rapid fire" ascii nocase
    $ctx6 = "auto clicker" ascii nocase
    $ctx7 = "cps" ascii nocase fullword

  condition:
    not GMAC_MINFP_BENIGN_PATH and
    filepath matches /\.(py|pyw)$/i and filesize <= 2MB and
    1 of ($lib*) and 1 of ($ctx*)
}
