rule Aurion_Lab_Synthetic_Marker
{
    meta:
        description = "Regra sintética para validar a integração local YARA-X do Aurion"
        author = "Aurion Project"
        license = "Internal test fixture; not a malware signature"
        confidence = "lab_only"

    strings:
        $marker = "AURION_LAB_SYNTHETIC_MARKER_2026"

    condition:
        $marker
}
