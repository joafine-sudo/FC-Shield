// Sample rules for FC Shield. Add your own .yar / .yara files to this folder.
// A match is reported as a detection, so only keep rules you trust.

rule EICAR_Test_File
{
    meta:
        description = "Harmless EICAR antivirus test string (stored as hex)"
    strings:
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        $eicar
}

rule Suspicious_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell that downloads and runs code from the internet"
    strings:
        $a = "DownloadString" nocase ascii wide
        $b = "IEX" nocase ascii wide
        $c = "Invoke-Expression" nocase ascii wide
        $d = "-EncodedCommand" nocase ascii wide
    condition:
        $a and ($b or $c or $d)
}
