/*
  airlock's own rules, compiled into the image next to YARA-Forge's package
  (in their own namespace, so a name that exists in both is no conflict).

  The EICAR test file is what `airlock selftest` drops to prove that YARA and
  the autopsy VM work. YARA-Forge removed its rule for it in November 2026,
  which failed the self-test and so blocked every viewer update: the check
  must not depend on somebody else's package.
*/
rule Malw_Eicar
{
    meta:
        description = "The EICAR antivirus test file (harmless, made for testing scanners)"
        author = "airlock"
        score = 50
    strings:
        // In hex, so that scanners don't flag this rule file itself.
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        $eicar at 0 and filesize <= 128
}
