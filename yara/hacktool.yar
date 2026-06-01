import "pe"
import "dotnet"

rule HACKTOOL_CHEATENGINE_PE : hacktool cheatengine pe {
  meta:
    author = "Jumarf"
    description = "Strict detection of Cheat Engine PE artifacts"
    scope = "PE payloads"

  strings:
    $ce_name = "Cheat Engine" ascii wide nocase
    $ce_exe = "Cheat Engine.exe" ascii wide nocase
    $ce_drv1 = "dbk64.sys" ascii wide nocase
    $ce_drv2 = "dbk32.sys" ascii wide nocase
    $ce_dll1 = "speedhack-i386.dll" ascii wide nocase
    $ce_dll2 = "speedhack-x86_64.dll" ascii wide nocase
    $ce_dll3 = "vehdebug-i386.dll" ascii wide nocase
    $ce_dll4 = "vehdebug-x86_64.dll" ascii wide nocase
    $ce_misc1 = "tutorial-i386.exe" ascii wide nocase
    $ce_misc2 = "tutorial-x86_64.exe" ascii wide nocase

  condition:
    pe.is_pe and
    (
      1 of ($ce_drv*, $ce_dll*, $ce_misc*) or
      ($ce_name and 1 of ($ce_drv*, $ce_dll*, $ce_misc*)) or
      $ce_exe
    )
}

rule HACKTOOL_CLUMSY_PE : hacktool network clumsy pe {
  meta:
    author = "Jumarf"
    description = "Strict detection of Clumsy packet manipulation tooling"
    scope = "PE payloads"

  strings:
    $event1 = "Global\\CLUMSY_IS_RUNNING_EVENT_NAME" ascii wide
    $msg1 = "Theres' already an instance of clumsy running." ascii wide
    $msg2 = "You're running 32bit clumsy on 64bit Windows, which wouldn't work. Please use the 64bit clumsy version." ascii wide
    $msg3 = "Started filtering. Enable functionalities to take effect." ascii wide
    $msg4 = "Stopped. To begin again, edit criteria and click Start." ascii wide
    $ui1 = "loopback packets" ascii wide
    $ui2 = "NOTICE: When capturing localhost (loopback) packets, you CAN'T include inbound criteria." ascii wide
    $ui3 = "Filters like 'udp' need to be 'udp and outbound' to work. See readme for more info." ascii wide
    $ui4 = "clumsy " ascii wide

  condition:
    pe.is_pe and
    (
      $event1 or
      (1 of ($msg*) and 1 of ($ui*)) or
      ($ui4 and 2 of ($msg*, $ui1, $ui2, $ui3))
    )
}

rule HACKTOOL_NETLIMITER_PE : hacktool network netlimiter pe {
  meta:
    author = "Jumarf"
    description = "Strict detection of NetLimiter"
    scope = "PE payloads"

  strings:
    $brand = "NetLimiter" ascii wide
    $vendor = "Locktime Software" ascii wide
    $exe1 = "NLClientApp.exe" ascii wide
    $exe2 = "NLDiag.exe" ascii wide
    $svc1 = "nlsvc.exe" ascii wide
    $svc2 = "nlsvc" ascii wide fullword
    $drv1 = "nldrv" ascii wide fullword
    $api1 = "NetLimiter.Service.NLClient" ascii wide
    $api2 = "NetLimiter.Service.NLService" ascii wide
    $path1 = "C:\\Program Files\\Locktime Software\\NetLimiter\\NetLimiter.dll" ascii wide
    $path2 = "C:\\Program Files\\Locktime Software\\NetLimiter 4\\NetLimiter.dll" ascii wide

  condition:
    pe.is_pe and
    (
      ($brand and 1 of ($exe*, $svc*, $drv*, $api*, $path*)) or
      ($vendor and 2 of ($exe*, $svc*, $drv*, $api*, $path*))
    )
}

rule HACKTOOL_NOPING_PE : hacktool network noping pe {
  meta:
    author = "Jumarf"
    description = "Strict detection of NoPing"
    scope = "PE payloads"

  strings:
    $brand1 = "NoPing" ascii wide
    $brand2 = "NoPing Game Booster" ascii wide
    $dom1 = "noping.com" ascii wide
    $dom2 = "nptunnel.com" ascii wide
    $ui1 = "Optimize this game" ascii wide
    $ui2 = "Optimize Game" ascii wide
    $ui3 = "Turbo Games" ascii wide
    $ui4 = "Smart Exit" ascii wide
    $ui5 = "Start NoPing with Windows" ascii wide
    $ui6 = "Windows Packet Filter" ascii wide
    $ui7 = "Game Statistics" ascii wide
    $ui8 = "DISCONNECT" ascii wide
    $ui9 = "Select the server" ascii wide
    $feat1 = "Multi Connection" ascii wide
    $feat2 = "Multi Internet" ascii wide
    $feat3 = "AI Route Calculation" ascii wide

  condition:
    pe.is_pe and
    (
      (1 of ($brand*) and 2 of ($ui*)) or
      (1 of ($brand*, $dom1, $dom2) and 2 of ($feat*)) or
      ($brand1 and 1 of ($feat*) and 1 of ($ui*))
    )
}

rule HACKTOOL_EXITLAG_PE : hacktool network exitlag pe {
  meta:
    author = "Jumarf"
    description = "Strict detection of ExitLag"
    scope = "PE payloads"

  strings:
    $brand1 = "ExitLag" ascii wide
    $dom1 = "exitlag.com" ascii wide
    $ui1 = "Apply Routes" ascii wide
    $ui2 = "CONNECTED" ascii wide
    $ui3 = "Choose a region or server" ascii wide
    $ui4 = "Automatic choice" ascii wide
    $ui5 = "ExitLag ON" ascii wide
    $feat1 = "Multipath Connection" ascii wide
    $feat2 = "Multi Internet" ascii wide
    $feat3 = "FPS Boost" ascii wide
    $feat4 = "Traffic Shaper" ascii wide
    $feat5 = "Network Analyzer" ascii wide
    $feat6 = "RAM Cleaner" ascii wide

  condition:
    pe.is_pe and
    (
      ($brand1 and 2 of ($ui*)) or
      (1 of ($brand1, $dom1) and 2 of ($feat*)) or
      ($brand1 and $ui1 and 1 of ($feat*))
    )
}

rule HACKTOOL_OPTIMIZER_SYSTEM_TWEAKER_PE : hacktool optimizer tweaker pe {
  meta:
    author = "Jumarf"
    description = "Detection of the Optimizer Windows tweaking utility frequently bundled with cheat packs"
    scope = "PE payloads"

  strings:
    $a = "https://github.com/hellzerg/optimizer" ascii wide nocase
    $b = "Optimizer {0} - .NET Framework {1} - Experimental build: {2}" ascii wide nocase
    $c = "Hosts Editor" ascii wide nocase
    $d = "Pinger Tool" ascii wide nocase
    $e = "Disable Windows Defender" ascii wide nocase
    $f = "Disable Game Bar" ascii wide nocase
    $g = "Rapidly change DNS server" ascii wide nocase
    $h = "loading startup && hosts items" ascii wide nocase

  condition:
    pe.is_pe and
    dotnet.is_dotnet and
    5 of them
}

rule HACKTOOL_UPLAY_R1_LOADER_DLL : hacktool loader dll pe {
  meta:
    author = "Jumarf"
    description = "Detection of the Uplay API r1 loader DLL often renamed inside cheat bundles"
    scope = "PE payloads"

  strings:
    $a = "Uplay API r1 loader" ascii wide nocase
    $b = "ubiorbitapi_r1_loader64.dll" ascii wide nocase
    $c = "uplay_r164.dll" ascii wide nocase
    $d = "This indicates a bug in your application. It is most likely the result of calling an MSIL-compiled (/clr) function from a native constructor or from DllMain." ascii wide nocase

  condition:
    pe.is_pe and
    all of them
}
