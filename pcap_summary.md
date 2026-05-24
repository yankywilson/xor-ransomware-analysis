# FUCKFBI — Network analysis summary

**Author:** yankywilson
**Date:** May 2026
**TLP:** CLEAR

## Source

Triage sandbox detonation `260524-qz2ntsdz9q`, behavioral profile 2 (Win10 v2004). Equivalent PCAPs from behavioral profiles 1 (Win10 LTSC) and 3 (Win11) show the same pattern.

## Summary statistics

| Metric | Value |
|---|---|
| Total packets | 19,550 |
| Total bytes | 13,657,477 (13.6 MB) |
| Capture duration | ~150 seconds |
| Sandbox VM IP | `10.127.1.110` |
| Unique outbound destinations | 21 |
| TLS Client Hellos | 31 |
| Unique SNI values | 8 |
| HTTP requests | 13 |

## What's on the wire

Every outbound connection from the sandbox VM falls into one of three categories.

### Microsoft telemetry

| Hostname | Purpose |
|---|---|
| `settings-win.data.microsoft.com` | Windows settings sync |
| `arc.msn.com` | MSN Activity-Reporting Client |
| `login.live.com` | Microsoft account auth |
| `slscr.update.microsoft.com` | Software Licensing Service |
| `ris.api.iris.microsoft.com` | Iris reporting service |
| `nexusrules.officeapps.live.com` | Office rules |
| `dl.delivery.mp.microsoft.com` | Windows Update delivery |
| `fe3cr.delivery.mp.microsoft.com` | Windows Update front-end |
| `dns.msftncsi.com` | Network connectivity check |

### Microsoft CDN

| Hostname | Resolves to |
|---|---|
| `res.public.onecdn.static.microsoft` | Cloudflare and Akamai-fronted Microsoft CDN |

### PKI / OCSP / CRL

| Hostname | Purpose |
|---|---|
| `c.pki.goog` | Google Trust Services PKI |
| `ocsp.digicert.com` | DigiCert OCSP |
| `crl3.digicert.com` | DigiCert CRL |
| `oneocsp.microsoft.com` | Microsoft OCSP |
| `ctldl.windowsupdate.com` | Windows CTL download |

## What's NOT on the wire

| Expected (per Triage process tree) | Observed in PCAP |
|---|---|
| `i.postimg.cc` (wallpaper image host) | None — zero packets, zero DNS queries |
| `HnfWbLDC/dwdwd.png` (specific image path) | None |
| Operator C2 of any kind | None |
| Beaconing pattern | None |
| Exfiltration | None |
| Tor / I2P | None |
| Cryptocurrency RPC | None |

## DNS resolutions (full list)

```
arc.msn.com
    -> 20.223.35.26
    -> arc.trafficmanager.net
    -> iris-de-prod-azsc-v2-neu.northeurope.cloudapp.azure.com

c.pki.goog
    -> 142.251.30.94
    -> pki-goog.l.google.com

crl3.digicert.com
    -> 162.159.142.9
    -> 172.66.2.5
    -> crl.edge.digicert.com
    -> ocsp.digicert.com.cdn.cloudflare.net

ctldl.windowsupdate.com
    -> 199.232.210.172
    -> 199.232.214.172
    -> bg.microsoft.map.fastly.net
    -> ctldl.windowsupdate.com.delivery.microsoft.com
    -> wu-b-net.trafficmanager.net

dl.delivery.mp.microsoft.com
    -> 2.19.117.11
    -> 2.19.117.27
    -> a1683.dscd.akamai.net
    -> dl.delivery.mp.microsoft.com.delivery.microsoft.com

dns.msftncsi.com -> 131.107.255.255

fe3cr.delivery.mp.microsoft.com
    -> 74.178.240.51
    -> fe3.delivery.mp.microsoft.com

login.live.com
    -> 20.190.160.4 (and 5 other IPs in the 20.190.160.0/24, 40.126.32.0/24 ranges)
    -> login.msa.msidentity.com

nexusrules.officeapps.live.com
    -> 52.111.227.14

ocsp.digicert.com
    -> 23.11.40.157
    -> cdp1.digicert.com.akamaized.net

oneocsp.microsoft.com
    -> 204.79.197.203
    -> oneocsp-microsoft-com.a-0003.a-msedge.net

res.public.onecdn.static.microsoft
    -> 104.18.18.203, 104.18.19.203 (Cloudflare)
    -> 2.19.117.16, 2.19.117.23, 2.19.117.26, 2.19.117.28, 2.19.117.29, 2.19.117.38 (Akamai)

ris.api.iris.microsoft.com
    -> 20.166.91.193

settings-win.data.microsoft.com
    -> 20.42.179.192, 4.247.188.224, 40.84.85.40

slscr.update.microsoft.com
    -> 135.233.95.144, 74.178.240.61, 74.178.76.128
```

## TLS SNI values observed

```
10 res.public.onecdn.static.microsoft
 6 arc.msn.com
 5 settings-win.data.microsoft.com
 4 login.live.com
 3 slscr.update.microsoft.com
 1 fe3cr.delivery.mp.microsoft.com
 1 ris.api.iris.microsoft.com
 1 nexusrules.officeapps.live.com
```

All eight SNI values are Microsoft. No third-party hostnames.

## Wireshark filter for noise elimination

To confirm zero malicious activity, this filter strips all observed benign destinations:

```
ip.src == 10.127.1.110 and !(ip.dst == 8.8.8.8) and
!(ip.dst == 2.19.117.11) and !(ip.dst == 2.19.117.23) and
!(ip.dst == 2.19.117.28) and !(ip.dst == 4.247.188.224) and
!(ip.dst == 20.42.179.192) and !(ip.dst == 20.166.91.193) and
!(ip.dst == 20.190.160.4) and !(ip.dst == 20.223.35.26) and
!(ip.dst == 23.11.40.157) and !(ip.dst == 40.84.85.40) and
!(ip.dst == 52.111.227.14) and !(ip.dst == 74.178.240.51) and
!(ip.dst == 104.18.19.203) and !(ip.dst == 135.233.95.144) and
!(ip.dst == 142.251.30.94) and !(ip.dst == 162.159.142.9) and
!(ip.dst == 172.66.2.5) and !(ip.dst == 199.232.210.172) and
!(ip.dst == 204.79.197.203) and !(ip.dst == 74.178.240.61)
```

Result: **zero packets**.

## Conclusion

FUCKFBI operates entirely offline during its encryption phase. Every observable network artifact in the Triage detonation is from the host Windows OS, not the malware. The PowerShell `Invoke-WebRequest` to `i.postimg.cc/HnfWbLDC/dwdwd.png` captured in Triage's process tree never reached the network during the observed runtime.

Network-only detection — NetFlow analysis, DNS sinkholing, TLS SNI inspection, IDS signatures on C2 patterns — will not catch this sample. Detection must come from endpoint signals: the file write of `decryption_key.fuckfbi`, the mass appearance of `.fuckfbi` extensions, the drop of `READ_ME_FBI.txt`, the PowerShell child process with the embedded `SystemParametersInfo` Wallpaper TypeDefinition.

---

**Repo:** https://github.com/yankywilson/fuckfbi-ransomware
