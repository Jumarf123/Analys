rule doomsday
{
    meta:
      author = "Jumarf"
      category = "doomsday"
      confidence = "high"
    strings:
        $h1 = { 18 f9 55 95 4e e4 58 64 86 2d 32 98 21 9e 8f 25 b7 36 10 05 4f dd cf 5c 5f e8 c5 d4 c7 92 33 2d d3 67 7d b8 82 68 38 73 86 3c 1a c2 00 30 1b 80 }
        $h2 = { 43 00 fb 82 21 94 50 23 02 bb f1 c4 9b b8 e4 67 7f ea 03 c2 d7 4c 49 d3 41 3a c6 f9 6b 49 b9 c2 33 ba 48 c8 8c 33 30 33 1d 18 06 79 1c 3b 3e 04 }
        $h3 = { 39 ff 32 b7 c5 72 17 eb d6 5a 6e 6c cc 14 40 d5 51 58 6d 2b dd c2 35 af ca 67 01 91 ac f9 2a ac c0 51 3d 35 f9 77 f5 a2 ed 3f 20 93 c8 f2 eb ec }
        $h4 = { b2 0b 03 f5 1c d7 46 30 ce 0a 5f 8f 70 a1 b7 f7 9b 73 3c 25 f0 86 f6 dc 23 9f 08 b5 d5 2e 30 2f 60 a8 15 4d f5 00 09 8f 30 28 a0 9f af 82 08 26 }
        $h5 = { 0a 18 bc 39 e6 12 d5 8f 5c 99 9c 55 8b e6 6f 3e fb 6c 5b 4c b9 84 17 96 4f 68 f4 e8 82 66 98 d7 ce 0f e6 3b 99 a2 f5 17 e8 c4 f3 71 95 e2 06 3f }
        $h6 = { 52 d4 66 0c 0d e4 a1 77 89 32 7d 4a b4 41 fd e1 3d ed 77 4a 1e 75 46 64 98 dc 59 0b 57 ba ed 5a 17 ee cb 68 28 a6 3a d1 7f 6b f5 f1 ec 4a 70 45 }
        $h7 = { aa 5c f9 c9 5f 12 69 22 40 b4 58 71 8e 4d 94 92 ab 58 25 ea 2b 7e 16 cf 0a 79 2b 70 9e ae 18 4f 91 32 55 c7 7e c3 db 4d 6e a2 81 23 ca 3f b4 09 }
        $h8 = { 88 87 17 e5 83 59 ca ce 04 61 dc 79 ec c2 25 b1 7f db 5c a7 50 d1 bd 08 6b 19 a1 1d 60 90 e4 ea ab 58 7c 8a d6 83 72 02 f2 e2 d3 b1 4d 6d 7d 42 }
        $h9 = { c5 19 a6 77 44 42 2d ed c3 bf 23 4f 0b e0 30 0c d5 5e 8b 25 3b 33 2a 3d ba cc 97 f6 11 da 2f fd f4 22 b1 2b 02 fd 71 1e 41 d6 26 cc 1b de 4a 17 }
        $h10 = { c4 0f be e5 b0 b1 fc b6 ac 98 a4 a3 b1 2c d6 8f a0 27 5d 92 78 df d8 6a 0e d4 77 b2 a3 f4 94 57 36 9f 4c 80 74 26 b4 e7 98 af cb fa 14 24 65 f5 }

    condition:
        1 of ($h*)
}


rule doomsday2
{
    meta:
      author = "Jumarf"
      category = "doomsday class"
      confidence = "medium"
    strings:
        $h1 = { 6e 65 74 2f 6a 61 76 61 2f 66 2e 63 6c 61 73 73 }
        $h2 = { 6E 65 74 2F 6A 61 76 61 2F 67 2E 63 6C 61 73 73 }
        $h3 = { 6E 65 74 2F 6A 61 76 61 2F 68 2E 63 6C 61 73 73 }
        $h4 = { 6E 65 74 2F 6A 61 76 61 2F 69 2E 63 6C 61 73 73 }
        $h5 = { 6E 65 74 2F 6A 61 76 61 2F 6B 2E 63 6C 61 73 73 }
        $h6 = { 6E 65 74 2F 6A 61 76 61 2F 6C 2E 63 6C 61 73 73 }
        $h7 = { 6E 65 74 2F 6A 61 76 61 2F 6D 2E 63 6C 61 73 73 }
        $h8 = { 6E 65 74 2F 6A 61 76 61 2F 72 2E 63 6C 61 73 73 }
        $h9 = { 6E 65 74 2F 6A 61 76 61 2F 73 2E 63 6C 61 73 73 }
        $h10 = { 6E 65 74 2F 6A 61 76 61 2F 74 2E 63 6C 61 73 73 }
        $h11 = { 6E 65 74 2F 6A 61 76 61 2F 79 2E 63 6C 61 73 73 }


    condition:
        2 of ($h*)
}