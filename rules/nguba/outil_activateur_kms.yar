// Activateurs pirates de Windows et d'Office. L'outil n'est pas forcément un
// virus, mais il est très souvent distribué avec un : NGUBA le signale « à
// vérifier » et ne le met pas en quarantaine tout seul (voir `Detection::is_tool`).

import "pe"

rule Outil_Activateur_KMS
{
    meta:
        description = "Activateur pirate de Windows ou d'Office : souvent accompagné de logiciels malveillants"
        severity = "medium"

    strings:
        $n1 = "KMSELDI" ascii wide nocase
        $n2 = "AutoPico" ascii wide nocase
        $n3 = "KMSpico" ascii wide nocase
        $n4 = "KMSAuto" ascii wide nocase
        $n5 = "Service_KMS" ascii wide nocase
        $n6 = "SECOH-QAD" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        filesize < 40MB and
        (
            for any k, v in pe.version_info : (
                (k == "ProductName" or k == "FileDescription" or k == "InternalName" or k == "OriginalFilename") and
                v matches /(KMSELDI|AutoPico|KMSpico|KMSAuto|SECOH-QAD)/i
            ) or
            // Un seul nom peut être cité par un programme honnête (désinstalleur, antivirus).
            2 of them
        )
}
