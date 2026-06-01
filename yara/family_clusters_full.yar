/*
  Generated defensive YARA/YARA-X compatible rules.
  Scope: classification and triage for Minecraft 1.8 cheats, clickers, injectors, loaders, packers, scripts and bypass/cleanup artifacts.
  Notes: filepath-based rules require external variable filepath.
*/

import "pe"
import "math"


private rule FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH {
  condition:
    filepath matches /\.(yar|yara)$/i
}

/*
  family_clusters_full.yar
  Concrete family/pack clusters from supplied rulebase and known strings.
  These are intentionally separate from generic clicker/injector/loader rules.
*/

private rule FAM2_HELPER_NONPE_NOT_RULE_LOG_CACHE {
  condition:
    not filepath matches /\.(yar|jsonl|sqlite|db|rlib|pdb|log|html)$/i and
    not filepath matches /\\\.codex\\/i and
    not filepath matches /\\Yandex\\YandexBrowser\\User Data\\/i
}

rule FAM2_THUNDER_CLICKER_HIGH : family thunder clicker pe {
  meta:
    author = "Jumarf"
    category = "family_clicker"
    confidence = "high"
    description = "Thunder Clicker family markers."
  strings:
    $a1 = "ThunderClicker4.0" ascii wide nocase
    $a2 = "ThunderClicker4._0" ascii wide nocase
    $a3 = "Join Thunder chatapp!" ascii wide nocase
    $a4 = "chatapp.gg/yuYbEXentt" ascii wide nocase
    $a5 = "LeftClickerPanel" ascii wide nocase
    $a6 = "RightClickerPanel" ascii wide nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and 1 of ($a1, $a2) and 2 of ($a3, $a4, $a5, $a6)
    )
}

rule FAM2_EMPTYCLICKER_HIGH : family emptyclicker clicker pe {
  meta:
    author = "Jumarf"
    category = "family_clicker"
    confidence = "high"
    description = "EmptyClicker family markers."
  strings:
    $e1 = "EmptyClicker" ascii wide nocase
    $e2 = "empty clicker" ascii wide nocase
    $e3 = "emptyclicker.pdb" ascii wide nocase
    $e4 = "Left CPS" ascii wide nocase
    $e5 = "Right CPS" ascii wide nocase
    $e6 = "Break Blocks" ascii wide nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and 1 of ($e1, $e2, $e3) and 2 of ($e4, $e5, $e6)
    )
}

rule FAM2_TYLOW_CLIENT_HIGH : family tylow minecraft pe {
  meta:
    author = "Jumarf"
    category = "family_minecraft_cheat"
    confidence = "high"
    description = "Tylow/Blink/Visuals+ style Minecraft client markers."
  strings:
    $t1 = "Tylow" ascii wide nocase
    $t2 = "Blink" ascii wide nocase fullword
    $t3 = "Visuals+" ascii wide nocase
    $t4 = "KillAura" ascii wide nocase
    $t5 = "Velocity" ascii wide nocase
    $t6 = "Reach" ascii wide nocase fullword
    $t7 = "net/minecraft/client/Minecraft" ascii wide nocase
    $t8 = "Hypixel" ascii wide nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and 1 of ($t1, $t2, $t3) and 3 of ($t4, $t5, $t6, $t7, $t8)
    )
}

rule FAM2_DREAMPOOL_CLIENT_HIGH : family dreampool minecraft pe {
  meta:
    author = "Jumarf"
    category = "family_minecraft_cheat"
    confidence = "high"
    description = "Dreampool client/loader markers."
  strings:
    $d1 = "dreampoolhack.ru" ascii wide nocase
    $d2 = "Need update! Go to DreampoolHack.ru" ascii wide nocase
    $d3 = "minecraft-launcher" ascii wide nocase
    $d4 = "OptiFine.jar" ascii wide nocase
    $d5 = "tokio-1.27.0/src/net/tcp/socket.rs" ascii wide nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and 3 of ($d*)
    )
}

rule FAM2_AVALONE_LOADER_HIGH : family avalone loader pe {
  meta:
    author = "Jumarf"
    category = "family_loader"
    confidence = "high"
    description = "Avalone ImGui loader markers."
  strings:
    $a1 = "LOADER AVALONE" ascii wide nocase
    $a2 = "ImGui Loader base.pdb" ascii wide nocase
    $a3 = "net/minecraft/launchwrapper/Launch" ascii wide nocase
    $a4 = "FMLLoader" ascii wide nocase
    $a5 = "TriggerBot" ascii wide nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and 1 of ($a1, $a2) and 2 of ($a3, $a4, $a5)
    )
}

rule FAM2_KENISIA_FALLEN_LOADER_HIGH : family kenisia fallen loader pe {
  meta:
    author = "Jumarf"
    category = "family_loader"
    confidence = "high"
    description = "Kenisia/Fallen loader marker."
  strings:
    $k1 = "KenisiaLoader.pdb" ascii wide nocase
    $k2 = "Kenisia" ascii wide nocase
    $k3 = "Fallen Loader" ascii wide nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and 1 of ($k*) and pe.imports(/kernel32\.dll/i, /(OpenProcess|VirtualAllocEx|WriteProcessMemory|CreateRemoteThread)/) > 0
    )
}

rule FAM2_COLLAPSE_PYINSTALLER_HIGH : family collapse pyinstaller loader pe {
  meta:
    author = "Jumarf"
    category = "family_loader"
    confidence = "high"
    description = "Collapse PyInstaller loader markers."
  strings:
    $c1 = "collapse.utils.Cheat" ascii nocase
    $c2 = "collapse.utils.Cheats" ascii nocase
    $c3 = "collapse.utils.Selector" ascii nocase
    $c4 = "collapse.utils.Settings" ascii nocase
    $c5 = "pyi-runtime-tmpdir" ascii nocase
    $c6 = "Cannot open PyInstaller archive from executable" ascii nocase
    $c7 = "_MEIPASS" ascii nocase
    $c8 = "minecraft)" ascii nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and filesize >= 5242880 and 6 of ($c*)
    )
}

rule FAM2_CELESTIAL_R77_PAYLOAD_HIGH : family celestial protected pe {
  meta:
    author = "Jumarf"
    category = "family_loader"
    confidence = "high"
    description = "Celestial/.r77 protected payload layout."
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and pe.imports(/urlmon\.dll/i, /URLDownloadToFileW/) > 0 and
          for any section in pe.sections : (section.name == ".r77" and section.raw_data_size >= 0x800000 and math.entropy(section.raw_data_offset, section.raw_data_size) >= 7.75)
    )
}

rule FAM2_SHPROJECT_PYINSTALLER_HIGH : family shproject pyinstaller pe {
  meta:
    author = "Jumarf"
    category = "family_loader"
    confidence = "high"
    description = "SH-Project/PyInstaller helper payload markers."
  strings:
    $s1 = "PYINSTALLER_STRICT_UNPACK_MODE" ascii nocase
    $s2 = "Could not load PyInstaller's embedded PKG archive" ascii nocase
    $s3 = "Could not side-load PyInstaller's PKG archive" ascii nocase
    $s4 = "pyi-runtime-tmpdir" ascii nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and filesize >= 6291456 and all of ($s*)
    )
}

rule FAM2_EXCELLENT_JAVA_LOADER_HIGH : family excellent java loader pe {
  meta:
    author = "Jumarf"
    category = "family_loader"
    confidence = "high"
    description = "Excellent/squad47 Java loader blob markers."
  strings:
    $e1 = "ru/squad47/Loader.class" ascii nocase
    $e2 = "GetModuleHandleA" ascii nocase
    $e3 = "GetProcAddress" ascii nocase
    $e4 = "VirtualProtect" ascii nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and filesize >= 10485760 and all of ($e*)
    )
}

rule FAM2_XAMELEON_BUNDLE_TEXT_HIGH : family xameleon nonpe {
  meta:
    author = "Jumarf"
    category = "family_xameleon"
    confidence = "high"
    description = "Xameleon bundle text/config artifacts."
  strings:
    $x1 = "xameleon.exe" ascii nocase
    $x2 = "server.exe" ascii nocase
    $x3 = "\"useGUI\": true" ascii nocase
    $x4 = "\"GUIPort\": 1487" ascii nocase
    $x5 = "https://t.me/xameleonclient" ascii nocase
    $x6 = "funtime.su" ascii nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          not pe.is_pe and FAM2_HELPER_NONPE_NOT_RULE_LOG_CACHE and 4 of ($x*)
    )
}

rule FAM2_XAMELEON_NODE_SERVER_HIGH : family xameleon node server pe {
  meta:
    author = "Jumarf"
    category = "family_xameleon"
    confidence = "high"
    description = "Xameleon bundled Node server payload markers."
  strings:
    $x1 = "snapshot\\xameleon-server\\index.js" ascii nocase
    $x2 = "\"xameleon-server\"" ascii nocase
    $x3 = "internal/bootstrap/loaders" ascii nocase
    $x4 = "tickprocessor-driver" ascii nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and 3 of ($x*) and pe.imports(/ws2_32\.dll/i, /(WSAStartup|connect|recv|send)/) > 0
    )
}

rule FAM2_TSUKUYOMI_TIMEWARP_BUNDLE_HIGH : family tsukuyomi timewarp nonpe {
  meta:
    author = "Jumarf"
    category = "family_tsukuyomi"
    confidence = "high"
    description = "Tsukuyomi/Timewarp bundle text/server/license artifacts."
  strings:
    $t1 = "launch tsukuyomi.exe with admin" ascii nocase
    $t2 = "launch \"patch.bat\" with admin" ascii nocase
    $t3 = "execute GetHWID.exe" ascii nocase
    $t4 = "copy past your hwid into HWID.txt" ascii nocase
    $t5 = "\"url\":\"https://api.github.com/gists/" ascii nocase
    $t6 = "select javaw.exe process, inject timewarp.dll" ascii nocase
    $t7 = "timewarp/configs" ascii nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          not pe.is_pe and FAM2_HELPER_NONPE_NOT_RULE_LOG_CACHE and 4 of ($t*)
    )
}

rule FAM2_TSUKUYOMI_VM_BOOT_PAYLOAD_HIGH : family tsukuyomi protected pe {
  meta:
    author = "Jumarf"
    category = "family_tsukuyomi"
    confidence = "high"
    description = "Tsukuyomi VM/protected large .boot payload."
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          pe.is_pe and filesize >= 41943040 and
          for any section in pe.sections : (section.name == ".boot" and section.raw_data_size >= 0x300000 and math.entropy(section.raw_data_offset, section.raw_data_size) >= 7.90)
    )
}

rule FAM2_TSUKUYOMI_LICENSE_RESPONSE_HIGH : family tsukuyomi license nonpe {
  meta:
    author = "Jumarf"
    category = "family_tsukuyomi"
    confidence = "high"
    description = "Tsukuyomi license response/gist artifact."
  strings:
    $a = "\"files\":{\"licenses.json\":{\"filename\":\"licenses.json\"" ascii nocase
    $b = "\"CategoryNames\":[\"friends\",\"customers\",\"media\"]" ascii nocase
    $c = "\"version.json\":{\"filename\":\"version.json\"" ascii nocase
    $d = "\"html_url\":\"https://gist.github.com/" ascii nocase
    $e = "tsukuyomi clicker licenses" ascii nocase
  condition:
    not pe.is_pe and FAM2_HELPER_NONPE_NOT_RULE_LOG_CACHE and $a and $b and 1 of ($c, $d, $e)
}

rule FAM2_TIMEWARP_CLIENT_HIGH : family timewarp minecraft pe {
  meta:
    author = "Jumarf"
    category = "family_minecraft_cheat"
    confidence = "high"
    description = "Timewarp injected client markers."
  strings:
    $a = "timewarp/configs" ascii wide nocase
    $b = "tw.pdb" ascii wide nocase
    $c = "timewarp.dll" ascii wide nocase
    $d = "select javaw.exe process" ascii wide nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    ((pe.is_pe and $c and 1 of ($a, $b)) or (not pe.is_pe and $d and $c))
}

rule FAM2_PACK05_SAVEMIN_PROTECTED_HIGH : family pack05 savemin protected pe {
  meta:
    author = "Jumarf"
    category = "family_protected_loader"
    confidence = "high"
    description = "Pack05/SaveMin giant protected custom-section layout. FP-reduced: raw section characteristics alone are no longer sufficient."
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and
    pe.is_pe and filesize >= 4194304 and
    for any section in pe.sections : (
      section.raw_data_size >= 0x300000 and math.entropy(section.raw_data_offset, section.raw_data_size) >= 7.70 and
      (
        section.name == ".IA3" or section.name == ".akr1" or section.name == ".x3<" or
        section.name == ".TqX" or section.name == ".6(J" or section.name == ".]hu"
      )
    )
}



rule FAM2_VAPE_CLIENT_HIGH : family vape minecraft cheat pe {
  meta:
    author = "Jumarf"
    category = "family_minecraft_cheat"
    confidence = "high"
    description = "Vape/Vape Lite Minecraft cheat client markers."
  strings:
    $v1 = "Vape Lite" ascii wide nocase
    $v2 = "Vape V4" ascii wide nocase
    $v3 = "Manthe" ascii wide nocase
    $v4 = "vape.gg" ascii wide nocase
    $m1 = "Minecraft" ascii wide nocase
    $m2 = "Hypixel" ascii wide nocase
    $m3 = "javaw.exe" ascii wide nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and pe.is_pe and 1 of ($v1, $v2, $v3, $v4) and 1 of ($m*)
}

rule FAM2_LIQUIDBOUNCE_JAR_HIGH : family liquidbounce minecraft cheat nonpe {
  meta:
    author = "Jumarf"
    category = "family_minecraft_cheat"
    confidence = "high"
    description = "LiquidBounce Java client markers."
  strings:
    $l1 = "LiquidBounce" ascii nocase
    $l2 = "net/ccbluex/liquidbounce" ascii nocase
    $l3 = "ccbluex.liquidbounce" ascii nocase
    $m1 = "KillAura" ascii nocase
    $m2 = "ClickGUI" ascii nocase
    $m3 = "ModuleManager" ascii nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and not pe.is_pe and 1 of ($l*) and 2 of ($m*)
}

rule FAM2_WURST_CLIENT_JAR_HIGH : family wurst minecraft cheat nonpe {
  meta:
    author = "Jumarf"
    category = "family_minecraft_cheat"
    confidence = "high"
    description = "Wurst Minecraft client markers."
  strings:
    $w1 = "Wurst Client" ascii nocase
    $w2 = "net/wurstclient" ascii nocase
    $w3 = "wurstclient" ascii nocase
    $m1 = "KillAura" ascii nocase
    $m2 = "ClickGUI" ascii nocase
    $m3 = "HackList" ascii nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and not pe.is_pe and 1 of ($w*) and 2 of ($m*)
}

rule FAM2_RAVEN_CLIENT_JAR_HIGH : family raven minecraft cheat nonpe {
  meta:
    author = "Jumarf"
    category = "family_minecraft_cheat"
    confidence = "high"
    description = "Raven/Raven B+ client markers."
  strings:
    $r1 = "Raven B+" ascii nocase
    $r2 = "RavenBPlus" ascii nocase
    $r3 = "keystrokesmod" ascii nocase
    $m1 = "KillAura" ascii nocase
    $m2 = "AimAssist" ascii nocase
    $m3 = "Reach" ascii nocase
  condition:
    not FAMILY_CLUSTERS_HELPER_FP_CONFIRMED_FALSE_PATH and not pe.is_pe and 1 of ($r*) and 2 of ($m*)
}
