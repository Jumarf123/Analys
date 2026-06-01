/*
  cheats_minecraft_combat_full.yar - balanced FP-reduced
  Scope: Minecraft/FiveM/Rust combat cheat artifacts with strong context.
  Notes: excludes Windows/System32/DriverStore/Program Files false positives; does not match wininet.dll/AMD driver DLLs.
*/

import "pe"

private rule CHM_BAL_HELPER_SUSPICIOUS_USER_PATH
{
  condition:
    filepath matches /\\(Downloads|Desktop|Documents|AppData\\Roaming\\\.minecraft|AppData\\Local\\Temp|cheat|hack|client|clicker|macro|loader|inject|bypass|screenshare|ss)\\/i
}

private rule CHM_BAL_HELPER_FP_BENIGN_PATH
{
  condition:
    (
      filepath matches /^C:\\Windows\\/i or
      filepath matches /^C:\\Program Files( \(x86\))?\\(Microsoft|WindowsApps|Java|Visual Studio|Google|Yandex|Steam|AMD|NVIDIA|Mozilla Firefox|nodejs|Git|PowerShell|Common Files|Kaspersky Lab|Office|Notepad\+\+|Resource Hacker)\\/i or
      filepath matches /^C:\\ProgramData\\(Microsoft|Kaspersky Lab|Epic|Package Cache)\\/i or
      filepath matches /\\DriverStore\\/i or
      filepath matches /\\Microsoft\.NET\\assembly\\/i or
      filepath matches /\\Windows\\assembly\\NativeImages_/i or
      filepath matches /\\wininet\.dll$/i or
      filepath matches /\\shell32\.dll$/i or
      filepath matches /\\amd[a-z0-9_\-]+\.(dll|sys)$/i or
      filepath matches /\\ati[a-z0-9_\-]+\.(dll|sys)$/i
    ) and not CHM_BAL_HELPER_SUSPICIOUS_USER_PATH
}

private rule CHM_BAL_HELPER_TARGET_FILE
{
  condition:
    filepath matches /\.(jar|class|json|cfg|conf|txt|yml|yaml|properties|toml|exe|dll)$/i
}

private rule CHM_BAL_HELPER_MINECRAFT_ENV_PATH
{
  condition:
    filepath matches /\\(\.minecraft|mods|versions|libraries|resourcepacks|config)\\/i or
    filepath matches /\\(Lunar Client|Badlion Client|Feather Client|TLauncher)\\/i
}

private rule CHM_BAL_HELPER_PE_OR_NONPLATFORM
{
  condition:
    not CHM_BAL_HELPER_FP_BENIGN_PATH and
    filesize < 300MB and CHM_BAL_HELPER_TARGET_FILE
}

rule CHM2_MINECRAFT_KNOWN_CLIENT_PACKAGE_HIGH : cheat minecraft client jar class
{
  meta:
    author = "Jumarf"
    category = "minecraft_combat_cheat"
    confidence = "high"
    description = "Known Minecraft cheat client package/class identifiers."
  strings:
    $lb1 = "net/ccbluex/liquidbounce" ascii wide nocase
    $lb2 = "LiquidBounce" ascii wide nocase
    $rv1 = "ravenweave" ascii wide nocase
    $rv2 = "keystrokesmod" ascii wide nocase
    $wt1 = "net/wurstclient" ascii wide nocase
    $wt2 = "WurstClient" ascii wide nocase
    $ar1 = "aristois" ascii wide nocase
    $im1 = "ImpactClient" ascii wide nocase
    $fu1 = "FutureClient" ascii wide nocase
    $me1 = "MeteorClient" ascii wide nocase
    $sk1 = "SigmaClient" ascii wide nocase
  condition:
    filepath matches /\.(jar|class|json|cfg|txt|exe|dll)$/i and
    1 of them
}

rule CHM2_MINECRAFT_COMBAT_MODULE_SET_HIGH : cheat minecraft combat module
{
  meta:
    author = "Jumarf"
    category = "minecraft_combat_cheat"
    confidence = "high"
    description = "Minecraft combat module set with multiple cheat modules and Minecraft context."
  strings:
    $mc1 = "minecraft" ascii wide nocase
    $mc2 = "javaw.exe" ascii wide nocase
    $mc3 = "net.minecraft" ascii wide nocase
    $mc4 = "hypixel" ascii wide nocase
    $mod1 = "KillAura" ascii wide nocase
    $mod2 = "Killaura" ascii wide nocase
    $mod3 = "AimAssist" ascii wide nocase
    $mod4 = "TriggerBot" ascii wide nocase
    $mod5 = "Reach" ascii wide nocase
    $mod6 = "Velocity" ascii wide nocase
    $mod7 = "AutoClicker" ascii wide nocase
    $mod8 = "Scaffold" ascii wide nocase
    $mod9 = "NoSlow" ascii wide nocase
    $mod10 = "Criticals" ascii wide nocase
    $mod11 = "AutoBlock" ascii wide nocase
    $mod12 = "HitBoxes" ascii wide nocase
  condition:
    (1 of ($mc*) or CHM_BAL_HELPER_MINECRAFT_ENV_PATH) and
    4 of ($mod*)
}

rule CHM2_MINECRAFT_MIXIN_EVENT_CHEAT_MED : cheat minecraft mixin event
{
  meta:
    author = "Jumarf"
    category = "minecraft_combat_cheat"
    confidence = "medium"
    description = "Minecraft mod/client event/mixin combat cheat artifact."
  strings:
    $ctx1 = "Mixin" ascii wide nocase
    $ctx2 = "EventUpdate" ascii wide nocase
    $ctx3 = "LivingUpdateEvent" ascii wide nocase
    $ctx4 = "AttackEntityEvent" ascii wide nocase
    $ctx5 = "RenderWorldLastEvent" ascii wide nocase
    $mc1 = "net.minecraft.client" ascii wide nocase
    $mc2 = "MinecraftForge" ascii wide nocase
    $cheat1 = "KillAura" ascii wide nocase
    $cheat2 = "AimAssist" ascii wide nocase
    $cheat3 = "Reach" ascii wide nocase
    $cheat4 = "Velocity" ascii wide nocase
    $cheat5 = "TriggerBot" ascii wide nocase
  condition:
    filepath matches /\.(jar|class|json|cfg|txt)$/i and
    2 of ($ctx*) and 1 of ($mc*) and 2 of ($cheat*)
}

rule CHM2_MINECRAFT_CONFIG_COMBAT_PROFILE_MED : cheat minecraft config
{
  meta:
    author = "Jumarf"
    category = "minecraft_config"
    confidence = "medium"
    description = "Minecraft cheat client config/profile with combat module values."
  strings:
    $key1 = "\"killaura\"" ascii nocase
    $key2 = "\"aimassist\"" ascii nocase
    $key3 = "\"triggerbot\"" ascii nocase
    $key4 = "\"reach\"" ascii nocase
    $key5 = "\"velocity\"" ascii nocase
    $key6 = "\"autoclicker\"" ascii nocase
    $key7 = "\"scaffold\"" ascii nocase
    $key8 = "\"critical\"" ascii nocase
    $val1 = "\"enabled\":true" ascii nocase
    $val2 = "\"mincps\"" ascii nocase
    $val3 = "\"maxcps\"" ascii nocase
    $val4 = "\"horizontal\"" ascii nocase
    $val5 = "\"vertical\"" ascii nocase
  condition:
    (CHM_BAL_HELPER_MINECRAFT_ENV_PATH or filepath matches /\\(config|profiles|settings)\\/i) and
    filepath matches /\.(json|cfg|conf|txt|yml|yaml|properties)$/i and
    4 of ($key*) and 1 of ($val*)
}

rule CHM2_PE_MINECRAFT_COMBAT_LOADER_HIGH : cheat minecraft pe loader
{
  meta:
    author = "Jumarf"
    category = "minecraft_loader"
    confidence = "high"
    description = "PE loader/client with Minecraft combat cheat context and input/injection capability."
  strings:
    $mc1 = "minecraft" ascii wide nocase
    $mc2 = "javaw.exe" ascii wide nocase
    $mc3 = "hypixel" ascii wide nocase
    $mc4 = "lunar client" ascii wide nocase
    $cheat1 = "KillAura" ascii wide nocase
    $cheat2 = "AimAssist" ascii wide nocase
    $cheat3 = "TriggerBot" ascii wide nocase
    $cheat4 = "AutoClicker" ascii wide nocase
    $cheat5 = "Reach" ascii wide nocase
    $cheat6 = "Velocity" ascii wide nocase
    $inj1 = "manual map" ascii wide nocase
    $inj2 = "inject" ascii wide nocase
    $inj3 = "loader" ascii wide nocase
    $inj4 = "HWID" ascii wide nocase
  condition:
    pe.is_pe and
    2 of ($mc*) and 2 of ($cheat*) and 1 of ($inj*)
}