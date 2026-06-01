/*
  Generated defensive YARA/YARA-X compatible rules.
  Scope: classification and triage for Minecraft 1.8 cheats, clickers, injectors, loaders, packers, scripts and bypass/cleanup artifacts.
  Notes: filepath-based rules require external variable filepath.
*/

import "pe"
import "math"


private rule CLICKERS_MINECRAFT18_HELPER_FP_CONFIRMED_FALSE_PATH {
  condition:
    filepath matches /\.(yar|yara)$/i
}

/*
  clickers_minecraft18_full.yar
  Only clickers, CPS tools, click macros and Minecraft 1.8 PvP mouse automation.
*/

private rule CLK2_HELPER_INPUT_API_PE {
  condition:
    pe.is_pe and pe.imports(/user32\.dll/i, /(GetAsyncKeyState|GetKeyState|GetKeyboardState|SendInput|mouse_event|keybd_event|SetCursorPos|GetCursorPos|SetWindowsHookExA|SetWindowsHookExW|PostMessageA|PostMessageW|SendMessageA|SendMessageW|RegisterRawInputDevices)/) > 0
}

private rule CLK2_HELPER_MC18_CONTEXT_STRINGS {
  strings:
    $mc1 = "minecraft" ascii wide nocase fullword
    $mc2 = "javaw.exe" ascii wide nocase
    $mc3 = "Lunar Client" ascii wide nocase
    $mc4 = "Badlion" ascii wide nocase
    $mc5 = "Hypixel" ascii wide nocase
    $mc6 = "1.8.9" ascii wide nocase
    $mc7 = "1.8.8" ascii wide nocase
    $mc8 = "net/minecraft/client/Minecraft" ascii wide nocase
    $mc9 = "pvplounge" ascii wide nocase
    $mc10 = "Minemen" ascii wide nocase
  condition:
    1 of ($mc*)
}

rule CLK2_MC18_CPS_UI_HIGH : clicker minecraft18 cps pe {
  meta:
    author = "Jumarf"
    category = "clicker"
    confidence = "high"
    description = "Minecraft 1.8 clicker UI strings with CPS/randomization controls."
  strings:
    $c1 = "autoclicker" ascii wide nocase
    $c2 = "auto clicker" ascii wide nocase
    $c3 = "clicker" ascii wide nocase
    $c4 = "left clicker" ascii wide nocase
    $c5 = "right clicker" ascii wide nocase
    $c6 = "leftclicker" ascii wide nocase
    $c7 = "rightclicker" ascii wide nocase
    $c8 = "clicks per second" ascii wide nocase
    $c9 = "cps" ascii wide nocase
    $c10 = "left cps" ascii wide nocase
    $c11 = "right cps" ascii wide nocase
    $c12 = "min cps" ascii wide nocase
    $c13 = "max cps" ascii wide nocase
    $c14 = "minimum cps" ascii wide nocase
    $c15 = "maximum cps" ascii wide nocase
    $c16 = "randomization" ascii wide nocase
    $c17 = "randomisation" ascii wide nocase
    $c18 = "jitter" ascii wide nocase
    $c19 = "jitter click" ascii wide nocase
    $c20 = "butterfly" ascii wide nocase
    $c21 = "butterfly click" ascii wide nocase
    $c22 = "blockhit" ascii wide nocase
    $c23 = "block hit" ascii wide nocase
    $c24 = "break blocks" ascii wide nocase
    $c25 = "inventory fill" ascii wide nocase
    $c26 = "smart mode" ascii wide nocase
    $c27 = "hold to click" ascii wide nocase
    $c28 = "toggle mode" ascii wide nocase
    $c29 = "click interval" ascii wide nocase
    $c30 = "delay between clicks" ascii wide nocase
    $c31 = "deviation" ascii wide nocase
    $c32 = "spike chance" ascii wide nocase
    $c33 = "drop chance" ascii wide nocase
    $c34 = "humanize" ascii wide nocase
    $c35 = "humanizer" ascii wide nocase
    $c36 = "aim assist" ascii wide nocase
    $c37 = "reach" ascii wide nocase
    $c38 = "velocity" ascii wide nocase
    $c39 = "hypixel" ascii wide nocase
    $c40 = "minecraft" ascii wide nocase
    $c41 = "1.8.9" ascii wide nocase
    $c42 = "1.8.8" ascii wide nocase
    $c43 = "1.7.10" ascii wide nocase
    $c44 = "lunar client" ascii wide nocase
    $c45 = "badlion" ascii wide nocase
    $c46 = "pvplounge" ascii wide nocase
  condition:
    not CLICKERS_MINECRAFT18_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and CLK2_HELPER_INPUT_API_PE and CLK2_HELPER_MC18_CONTEXT_STRINGS and
          1 of ($c1, $c2, $c3, $c4, $c5, $c6, $c7, $c8, $c10, $c11, $c12, $c13, $c14, $c15) and 3 of ($c9, $c16, $c17, $c18, $c19, $c20, $c21, $c22, $c23, $c24, $c25, $c26, $c27, $c28, $c29, $c30, $c31, $c32, $c33, $c34, $c35, $c36, $c37, $c38, $c39, $c40, $c41, $c42, $c43, $c44, $c45, $c46)
    )
}

rule CLK2_GENERIC_CPS_CLICKER_PE_MED : clicker cps pe {
  meta:
    author = "Jumarf"
    category = "clicker"
    confidence = "medium"
    description = "Generic CPS/autoclicker PE. No Minecraft context required."
  strings:
    $g1 = "autoclicker" ascii wide nocase
    $g2 = "auto clicker" ascii wide nocase
    $g3 = "clicks per second" ascii wide nocase
    $g4 = "left cps" ascii wide nocase
    $g5 = "right cps" ascii wide nocase
    $g6 = "min cps" ascii wide nocase
    $g7 = "max cps" ascii wide nocase
    $g8 = "randomized cps" ascii wide nocase
    $g9 = "click interval" ascii wide nocase
    $g10 = "jitter" ascii wide nocase fullword
    $g11 = "butterfly" ascii wide nocase fullword
  condition:
    not CLICKERS_MINECRAFT18_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and CLK2_HELPER_INPUT_API_PE and 4 of ($g*)
    )
}

rule CLK2_SINGLE_API_CLICKER_CONTEXT_LOW : clicker input_api pe {
  meta:
    author = "Jumarf"
    category = "clicker"
    confidence = "low"
    description = "Weak catch-all for clicker strings with any mouse/input API. Expected false positives."
  strings:
    $s1 = "clicker" ascii wide nocase fullword
    $s2 = "cps" ascii wide nocase fullword
    $s3 = "left mouse" ascii wide nocase
    $s4 = "right mouse" ascii wide nocase
    $s5 = "toggle click" ascii wide nocase
    $s6 = "hold to click" ascii wide nocase
  condition:
    not CLICKERS_MINECRAFT18_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and CLK2_HELPER_INPUT_API_PE and 2 of ($s*)
    )
}

rule CLK2_CLICK_RECORDER_MACRO_PE_MED : clicker macro recorder pe {
  meta:
    author = "Jumarf"
    category = "clicker"
    confidence = "medium"
    description = "Click/mouse macro recorder with playback/input APIs."
  strings:
    $r1 = "click recorder" ascii wide nocase
    $r2 = "macro recorder" ascii wide nocase
    $r3 = "recorded clicks" ascii wide nocase
    $r4 = "playback speed" ascii wide nocase
    $r5 = "repeat until stopped" ascii wide nocase
    $r6 = "mouse macro" ascii wide nocase
    $r7 = "record mouse" ascii wide nocase
    $r8 = "replay mouse" ascii wide nocase
  condition:
    not CLICKERS_MINECRAFT18_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and CLK2_HELPER_INPUT_API_PE and 3 of ($r*)
    )
}

rule CLK2_CLICKER_CONFIG_NONPE_MED : clicker config nonpe {
  meta:
    author = "Jumarf"
    category = "clicker_config"
    confidence = "medium"
    description = "Non-PE clicker config/log profile."
  strings:
    $j1 = "\"minCps\"" ascii nocase
    $j2 = "\"maxCps\"" ascii nocase
    $j3 = "\"leftClicker\"" ascii nocase
    $j4 = "\"rightClicker\"" ascii nocase
    $j5 = "\"jitter\"" ascii nocase
    $j6 = "\"breakBlocks\"" ascii nocase
    $j7 = "\"inventoryFill\"" ascii nocase
    $j8 = "\"randomization\"" ascii nocase
    $j9 = "\"minecraft\"" ascii nocase
  condition:
    not CLICKERS_MINECRAFT18_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          not pe.is_pe and filesize <= 1048576 and 4 of ($j*)
    )
}

rule CLK2_PYTHON_CLICKER_SCRIPT_MED : clicker python script nonpe {
  meta:
    author = "Jumarf"
    category = "clicker_script"
    confidence = "medium"
    description = "Python clicker/macro script using pyautogui/pynput/win32api style APIs."
  strings:
    $p1 = "pyautogui.click" ascii nocase
    $p2 = "pynput.mouse" ascii nocase
    $p3 = "win32api.mouse_event" ascii nocase
    $p4 = "GetAsyncKeyState" ascii nocase
    $p5 = "SendInput" ascii nocase
    $p6 = "time.sleep" ascii nocase
    $p7 = "cps" ascii nocase fullword
    $p8 = "autoclicker" ascii nocase
    $p9 = "minecraft" ascii nocase
  condition:
    not CLICKERS_MINECRAFT18_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          not pe.is_pe and filesize <= 2097152 and 3 of ($p*)
    )
}

rule CLK2_AHK_CLICKER_SCRIPT_MED : clicker ahk script nonpe {
  meta:
    author = "Jumarf"
    category = "clicker_script"
    confidence = "medium"
    description = "AutoHotkey clicker/macro script."
  strings:
    $a1 = "AutoHotkey" ascii wide nocase
    $a2 = "Click" ascii wide fullword
    $a3 = "SetMouseDelay" ascii wide nocase
    $a4 = "GetKeyState" ascii wide nocase
    $a5 = "Loop" ascii wide fullword
    $a6 = "LButton" ascii wide nocase
    $a7 = "RButton" ascii wide nocase
    $a8 = "Sleep" ascii wide fullword
    $a9 = "minecraft" ascii wide nocase
  condition:
    not CLICKERS_MINECRAFT18_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          not pe.is_pe and filesize <= 2097152 and $a1 and 4 of ($a*)
    )
}

rule CLK2_DOTNET_WINFORMS_CLICKER_LAYOUT_HIGH : clicker dotnet winforms pe {
  meta:
    author = "Jumarf"
    category = "clicker"
    confidence = "high"
    description = ".NET/WinForms clicker panel/control names."
  strings:
    $w1 = "LeftClickerPanel" ascii wide nocase
    $w2 = "RightClickerPanel" ascii wide nocase
    $w3 = "MinCps" ascii wide nocase
    $w4 = "MaxCps" ascii wide nocase
    $w5 = "Randomization" ascii wide nocase
    $w6 = "BindButton" ascii wide nocase
    $w7 = "ToggleMode" ascii wide nocase
    $w8 = "OnMouseClick" ascii wide nocase
    $w9 = "TrackBar" ascii wide nocase
    $w10 = "NumericUpDown" ascii wide nocase
  condition:
    not CLICKERS_MINECRAFT18_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and 6 of ($w*) and CLK2_HELPER_INPUT_API_PE
    )
}

rule CLK2_NATIVE_IMGUI_CLICKER_UI_MED : clicker imgui pe {
  meta:
    author = "Jumarf"
    category = "clicker"
    confidence = "medium"
    description = "Native/ImGui style clicker UI strings."
  strings:
    $i1 = "Dear ImGui" ascii wide nocase
    $i2 = "Left Clicker" ascii wide nocase
    $i3 = "Right Clicker" ascii wide nocase
    $i4 = "CPS" ascii wide
    $i5 = "Randomize" ascii wide nocase
    $i6 = "Bind" ascii wide nocase fullword
    $i7 = "Minecraft" ascii wide nocase
    $i8 = "Hypixel" ascii wide nocase
  condition:
    not CLICKERS_MINECRAFT18_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and $i1 and 4 of ($i*) and CLK2_HELPER_INPUT_API_PE
    )
}

rule CLK2_MC18_CLICKER_PACKED_LOW : clicker packed minecraft18 pe {
  meta:
    author = "Jumarf"
    category = "clicker"
    confidence = "low"
    description = "Packed/protected PE with Minecraft clicker strings. Catch-all with expected false positives."
  strings:
    $pk1 = "autoclicker" ascii wide nocase
    $pk2 = "auto clicker" ascii wide nocase
    $pk3 = "clicker" ascii wide nocase
    $pk4 = "left clicker" ascii wide nocase
    $pk5 = "right clicker" ascii wide nocase
    $pk6 = "leftclicker" ascii wide nocase
    $pk7 = "rightclicker" ascii wide nocase
    $pk8 = "clicks per second" ascii wide nocase
    $pk9 = "cps" ascii wide nocase
    $pk10 = "left cps" ascii wide nocase
    $pk11 = "right cps" ascii wide nocase
    $pk12 = "min cps" ascii wide nocase
    $pk13 = "max cps" ascii wide nocase
    $pk14 = "minimum cps" ascii wide nocase
    $pk15 = "maximum cps" ascii wide nocase
    $pk16 = "randomization" ascii wide nocase
    $pk17 = "randomisation" ascii wide nocase
    $pk18 = "jitter" ascii wide nocase
    $pk19 = "jitter click" ascii wide nocase
    $pk20 = "butterfly" ascii wide nocase
    $pk21 = "butterfly click" ascii wide nocase
    $pk22 = "blockhit" ascii wide nocase
    $pk23 = "block hit" ascii wide nocase
    $pk24 = "break blocks" ascii wide nocase
    $pk25 = "inventory fill" ascii wide nocase
    $pk26 = "smart mode" ascii wide nocase
    $pk27 = "hold to click" ascii wide nocase
    $pk28 = "toggle mode" ascii wide nocase
    $pk29 = "click interval" ascii wide nocase
    $pk30 = "delay between clicks" ascii wide nocase
    $pk31 = "deviation" ascii wide nocase
    $pk32 = "spike chance" ascii wide nocase
    $pk33 = "drop chance" ascii wide nocase
    $pk34 = "humanize" ascii wide nocase
    $pk35 = "humanizer" ascii wide nocase
    $pk36 = "aim assist" ascii wide nocase
    $pk37 = "reach" ascii wide nocase
    $pk38 = "velocity" ascii wide nocase
    $pk39 = "hypixel" ascii wide nocase
    $pk40 = "minecraft" ascii wide nocase
    $pk41 = "1.8.9" ascii wide nocase
    $pk42 = "1.8.8" ascii wide nocase
    $pk43 = "1.7.10" ascii wide nocase
    $pk44 = "lunar client" ascii wide nocase
    $pk45 = "badlion" ascii wide nocase
    $pk46 = "pvplounge" ascii wide nocase
    $pk47 = "minemen" ascii wide nocase
    $pk48 = "mmc" ascii wide nocase
    $pk49 = "javaw.exe" ascii wide nocase
    $pk50 = "net/minecraft/client/Minecraft" ascii wide nocase
    $pk51 = "GetAsyncKeyState" ascii wide nocase
    $pk52 = "SendInput" ascii wide nocase
    $pk53 = "mouse_event" ascii wide nocase
    $pk54 = "SetWindowsHookEx" ascii wide nocase
    $pk55 = "PostMessage" ascii wide nocase
  condition:
    not CLICKERS_MINECRAFT18_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and CLK2_HELPER_MC18_CONTEXT_STRINGS and 1 of ($pk1, $pk2, $pk3, $pk4, $pk5, $pk6, $pk7, $pk8, $pk10, $pk11, $pk12, $pk13, $pk14, $pk15) and 3 of ($pk9, $pk16, $pk17, $pk18, $pk19, $pk20, $pk21, $pk22, $pk23, $pk24, $pk25, $pk26, $pk27, $pk28, $pk29, $pk30, $pk31, $pk32, $pk33, $pk34, $pk35, $pk36, $pk37, $pk38, $pk39, $pk40, $pk41, $pk42, $pk43, $pk44, $pk45, $pk46, $pk47, $pk48, $pk49, $pk50, $pk51, $pk52, $pk53, $pk54, $pk55) and
          (
            pe.number_of_imported_functions <= 80 or
            for any section in pe.sections : (section.raw_data_size >= 0x40000 and math.entropy(section.raw_data_offset, section.raw_data_size) >= 7.40)
          )
    )
}
