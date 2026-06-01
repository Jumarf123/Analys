/*
  Generated defensive YARA/YARA-X compatible rules.
  Scope: classification and triage for Minecraft 1.8 cheats, clickers, injectors, loaders, packers, scripts and bypass/cleanup artifacts.
  Notes: filepath-based rules require external variable filepath.
*/

import "pe"


private rule JAVA_MINECRAFT_ARTIFACTS_HELPER_FP_CONFIRMED_FALSE_PATH {
  condition:
    filepath matches /\.(yar|yara)$/i
}

/*
  java_minecraft_artifacts_full.yar
  Java/JAR/class Minecraft artifacts. Separate from PE clickers/loaders/injectors.
*/

private rule JAVA2_HELPER_CANDIDATE_PATH {
  condition:
    (filepath matches /\.(jar|class)$/i or filepath matches /\\\.minecraft\\/i or filepath matches /\\mods\\/i) and
    not filepath matches /^C:\\Program Files( \(x86\))?\\Java\\/i and
    not filepath matches /^C:\\Program Files( \(x86\))?\\Steam\\steamapps\\common\\.*\\.*\.dat$/i and
    not filepath matches /\\\.codex\\/i and
    not filepath matches /\.(yar|jsonl|sqlite|db|rlib|pdb|html|log|txt)$/i
}

rule JAVA2_MINECRAFT_CLIENT_MODULES_HIGH : java minecraft cheat nonpe {
  meta:
    author = "Jumarf"
    category = "java_minecraft_cheat"
    confidence = "high"
    description = "Java Minecraft client modules in JAR/class artifacts."
  strings:
    $m1 = "net/minecraft/client/Minecraft" ascii nocase
    $m2 = "net.minecraft.client.Minecraft" ascii nocase
    $m3 = "ModuleManager" ascii nocase
    $m4 = "Category.COMBAT" ascii nocase
    $m5 = "Category.MOVEMENT" ascii nocase
    $m6 = "KillAura" ascii nocase
    $m7 = "TriggerBot" ascii nocase
    $m8 = "AimAssist" ascii nocase
    $m9 = "Velocity" ascii nocase
    $m10 = "Reach" ascii nocase fullword
    $m11 = "Scaffold" ascii nocase
    $m12 = "ClickGUI" ascii nocase
  condition:
    not JAVA_MINECRAFT_ARTIFACTS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          not pe.is_pe and JAVA2_HELPER_CANDIDATE_PATH and filesize >= 1024 and filesize <= 104857600 and 1 of ($m1, $m2) and 4 of ($m3, $m4, $m5, $m6, $m7, $m8, $m9, $m10, $m11, $m12)
    )
}

rule JAVA2_FORGE_LAUNCHWRAPPER_CLIENT_MED : java forge minecraft nonpe {
  meta:
    author = "Jumarf"
    category = "java_minecraft_cheat"
    confidence = "medium"
    description = "Forge/LaunchWrapper client-side modification artifact with cheat modules."
  strings:
    $f1 = "net/minecraft/launchwrapper/Launch" ascii nocase
    $f2 = "FMLLoader" ascii nocase
    $f3 = "MinecraftForge" ascii nocase
    $f4 = "OptiFine" ascii nocase
    $f5 = "Mixin" ascii nocase
    $c1 = "KillAura" ascii nocase
    $c2 = "AimAssist" ascii nocase
    $c3 = "TriggerBot" ascii nocase
    $c4 = "autoclicker" ascii nocase fullword
    $c5 = "attackaura" ascii nocase
  condition:
    not JAVA_MINECRAFT_ARTIFACTS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          not pe.is_pe and JAVA2_HELPER_CANDIDATE_PATH and filesize <= 104857600 and 2 of ($f*) and 2 of ($c*)
    )
}

rule JAVA2_CLIENT_CONFIG_JSON_MED : java minecraft config nonpe {
  meta:
    author = "Jumarf"
    category = "java_minecraft_config"
    confidence = "medium"
    description = "Minecraft client/module config JSON-like artifact."
  strings:
    $j1 = "\"modules\"" ascii nocase
    $j2 = "\"enabled\"" ascii nocase
    $j3 = "\"keybind\"" ascii nocase
    $j4 = "\"KillAura\"" ascii nocase
    $j5 = "\"attackaura\"" ascii nocase
    $j6 = "\"autoclicker\"" ascii nocase
    $j7 = "\"TriggerBot\"" ascii nocase
    $j8 = "\"AimAssist\"" ascii nocase
    $j9 = "\"ClickGUI\"" ascii nocase
    $j10 = "\"Scaffold\"" ascii nocase
  condition:
    not JAVA_MINECRAFT_ARTIFACTS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          not pe.is_pe and JAVA2_HELPER_CANDIDATE_PATH and filesize <= 5242880 and 2 of ($j1, $j2, $j3) and 3 of ($j4, $j5, $j6, $j7, $j8, $j9, $j10)
    )
}

rule JAVA2_CLASS_MAGIC_WITH_CHEAT_TERMS_MED : java class cheat nonpe {
  meta:
    author = "Jumarf"
    category = "java_minecraft_cheat"
    confidence = "medium"
    description = "Java class magic plus Minecraft cheat terms."
  strings:
    $cafebabe = { CA FE BA BE }
    $c1 = "KillAura" ascii nocase
    $c2 = "AimAssist" ascii nocase
    $c3 = "TriggerBot" ascii nocase
    $c4 = "attackaura" ascii nocase fullword
    $c5 = "Autoclicker" ascii nocase
    $c6 = "Minecraft" ascii nocase
  condition:
    not JAVA_MINECRAFT_ARTIFACTS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          not pe.is_pe and JAVA2_HELPER_CANDIDATE_PATH and $cafebabe at 0 and 3 of ($c*)
    )
}

rule JAVA2_JAR_MANIFEST_SUSPICIOUS_CLIENT_MED : java jar manifest nonpe {
  meta:
    author = "Jumarf"
    category = "java_minecraft_cheat"
    confidence = "medium"
    description = "JAR manifest/mod metadata with suspicious Minecraft client strings."
  strings:
    $z = { 50 4B 03 04 }
    $m1 = "META-INF/MANIFEST.MF" ascii nocase
    $m2 = "Main-Class" ascii nocase
    $m3 = "mcmod.info" ascii nocase
    $m4 = "fabric.mod.json" ascii nocase
    $c1 = "client" ascii nocase fullword
    $c2 = "hack" ascii nocase fullword
    $c3 = "cheat" ascii nocase fullword
    $c4 = "KillAura" ascii nocase
    $c5 = "ClickGUI" ascii nocase
    $c6 = "Hypixel" ascii nocase
  condition:
    not JAVA_MINECRAFT_ARTIFACTS_HELPER_FP_CONFIRMED_FALSE_PATH and
    (
          not pe.is_pe and JAVA2_HELPER_CANDIDATE_PATH and $z at 0 and 2 of ($m*) and 2 of ($c*)
    )
}

