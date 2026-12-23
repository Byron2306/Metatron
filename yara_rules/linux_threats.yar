/*
 * SERAPH Linux Threat Detection YARA Rules
 * High-signal detections for Linux reverse shells, webshells, and ELF/script droppers.
 */

rule Linux_Reverse_Shell_Bash_Interactive
{
    meta:
        description = "Detects interactive bash /dev/tcp reverse shell one-liners"
        severity = "critical"
        mitre_technique = "T1059.004"
    strings:
        $dev_tcp = "/dev/tcp/" ascii
        $bash_i = "bash -i" ascii
        $sh_i = "/bin/sh -i" ascii
        $redir = ">&" ascii
    condition:
        $dev_tcp and ($bash_i or $sh_i) and $redir
}

rule Linux_Reverse_Shell_Python_Socket
{
    meta:
        description = "Detects Python socket + pty/dup2 reverse shell"
        severity = "critical"
        mitre_technique = "T1059.006"
    strings:
        $s1 = "socket.socket" ascii
        $s2 = "os.dup2" ascii
        $s3 = "pty.spawn" ascii
        $s4 = "/bin/sh" ascii
        $s5 = "/bin/bash" ascii
    condition:
        $s1 and ($s2 or $s3) and ($s4 or $s5)
}

rule Linux_Webshell_PHP_Eval_Exec
{
    meta:
        description = "Detects PHP webshell evaluating remote input"
        severity = "high"
        mitre_technique = "T1505.003"
    strings:
        $php = "<?php" nocase ascii
        $eval_post = /evals*(s*$_(POST|GET|REQUEST|COOKIE)/ nocase ascii
        $sys_post = /(system|shell_exec|passthru|exec)s*(s*$_(POST|GET|REQUEST)/ nocase ascii
    condition:
        $php and ($eval_post or $sys_post)
}

rule EICAR_Standard_Antivirus_Test_File
{
    meta:
        description = "Standard EICAR test string for YARA pipeline verification"
        severity = "high"
        mitre_technique = "T1204"
    strings:
        $eicar = "X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $eicar
}
