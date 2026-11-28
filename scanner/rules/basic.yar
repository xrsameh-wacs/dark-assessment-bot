rule eicar_test_string
{
    meta:
        description = "EICAR antivirus test string"
        severity = "info"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}

rule suspicious_embedded_executable_header_in_script
{
    meta:
        description = "Windows PE header embedded inside a script/text file"
        severity = "medium"
    strings:
        $mz = "TVqQAAMAAAAEAAAA"
    condition:
        $mz at 0
}

rule hardcoded_private_key_marker
{
    meta:
        description = "PEM private key header present in repository files"
        severity = "high"
    strings:
        $k1 = "-----BEGIN RSA PRIVATE KEY-----"
        $k2 = "-----BEGIN OPENSSH PRIVATE KEY-----"
        $k3 = "-----BEGIN EC PRIVATE KEY-----"
    condition:
        any of them
}
