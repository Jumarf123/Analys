/*
  disguised_pe_strict.yar
  Purpose: Detect PE files renamed to any non-native extension or with no extension.

  External variable required:
    filepath = full Windows path passed by scanner
*/

import "pe"

private rule DISGPE_VALID_PE_AT_OFFSET_0
{
  condition:
    filesize >= 512 and filesize <= 0x40000000 and
    (
      pe.is_pe or
      (
        uint16(0) == 0x5A4D and
        uint32(0x3C) > 0 and
        uint32(0x3C) < filesize - 0x18 and
        uint32(uint32(0x3C)) == 0x00004550 and
        (
          uint16(uint32(0x3C) + 4) == 0x014c or
          uint16(uint32(0x3C) + 4) == 0x8664 or
          uint16(uint32(0x3C) + 4) == 0x01c0 or
          uint16(uint32(0x3C) + 4) == 0xaa64
        ) and
        uint16(uint32(0x3C) + 6) >= 1 and
        uint16(uint32(0x3C) + 6) <= 96 and
        (
          uint16(uint32(0x3C) + 24) == 0x010b or
          uint16(uint32(0x3C) + 24) == 0x020b or
          uint16(uint32(0x3C) + 24) == 0x0107
        )
      )
    )
}

private rule DISGPE_NATIVE_PE_EXTENSION
{
  condition:
    filepath matches /(?i)\.(exe|dll|sys|ocx|cpl|scr|com|efi|drv|mui|ax|tsp|bin|node|pyd|winmd|tlb|mun|msstyles|lex)$/ or
    filepath matches /(?i)\.ni\.dll$/
}

private rule DISGPE_HAS_EXTENSION
{
  condition:
    filepath matches /(?i)\.[^\\\.]+$/
}

rule DISGPE_PE_CONTENT_WITH_NON_NATIVE_EXTENSION_HIGH : disguise pe fake_extension high
{
  meta:
    author = "Jumarf"
    category = "disguise"
    confidence = "high"
    description = "PE at offset 0 with a non-native extension."

  condition:
    DISGPE_VALID_PE_AT_OFFSET_0 and
    DISGPE_HAS_EXTENSION and
    not DISGPE_NATIVE_PE_EXTENSION
}

rule DISGPE_PE_CONTENT_WITH_NO_EXTENSION_HIGH : disguise pe no_extension high
{
  meta:
    author = "Jumarf"
    category = "disguise"
    confidence = "high"
    description = "PE at offset 0 with no extension."

  condition:
    DISGPE_VALID_PE_AT_OFFSET_0 and
    not DISGPE_HAS_EXTENSION
}