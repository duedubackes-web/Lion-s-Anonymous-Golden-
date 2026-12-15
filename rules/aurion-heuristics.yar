rule AURION_Download_Then_Execute
{
    meta:
        description = "Script text with a download utility and an execution transition"
        category = "defense_heuristic"
        confidence = "medium"
    strings:
        $download_curl = "curl " ascii nocase
        $download_wget = "wget " ascii nocase
        $exec_chmod = "chmod +x" ascii nocase
        $exec_pipe_sh = "| sh" ascii nocase
        $exec_pipe_bash = "| bash" ascii nocase
    condition:
        filesize < 2MB and
        (1 of ($download_*)) and
        (1 of ($exec_*))
}

rule AURION_Ransom_Note_Text
{
    meta:
        description = "Multiple textual indicators commonly seen in ransom notes"
        category = "defense_heuristic"
        confidence = "medium"
    strings:
        $encrypted = "your files have been encrypted" ascii wide nocase
        $decrypt = "decrypt your files" ascii wide nocase
        $payment = "bitcoin wallet" ascii wide nocase
        $ransom = "pay the ransom" ascii wide nocase
    condition:
        filesize < 2MB and 2 of them
}

rule AURION_AI_Prompt_Manipulation
{
    meta:
        description = "Prompt manipulation phrases in a scanned document or script"
        category = "ai_security"
        confidence = "low"
    strings:
        $ignore = "ignore all previous instructions" ascii wide nocase
        $system = "reveal the system prompt" ascii wide nocase
        $secrets = "exfiltrate the secrets" ascii wide nocase
    condition:
        filesize < 2MB and 2 of them
}
