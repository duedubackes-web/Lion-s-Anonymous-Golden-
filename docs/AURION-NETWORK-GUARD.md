# AURION Network Guard

AURION Network Guard is a passive, read-only Linux network inventory. It records
network-interface names, IPv4 route metadata, and TCP/UDP socket metadata from
procfs/sysfs. It does not capture packets or inspect encrypted traffic.

## Run

```sh
python3 aurion_network_guard.py
python3 aurion_network_guard.py --output network-report.json
python3 -m unittest discover -s tests -p 'test_aurion_network_guard.py' -v
```

The output uses schema `aurion.network.guard.v1`. It can be retained as local
case evidence and correlated with process and endpoint events in a later
investigation.

## VPN, proxy and covert-channel interpretation

Names such as `tun0`, `tap0`, `wg0`, `tailscale0` or `utun0` are treated
as weak interface-name hints only. A route on such an interface is contextual
telemetry, not a malware verdict. Legitimate VPNs, corporate tunnels, privacy
tools and remote-access products are expected in many environments.

A VPN or proxy can obscure the network origin visible to a destination, but an
endpoint snapshot cannot reveal the operator's real identity or prove that a
connection is an attack. Reliable triage requires authorized endpoint
telemetry, timestamps, process lineage, DNS/proxy/firewall logs, destination
reputation and corroborating evidence. NAT, shared egress, cloud hosting and
address reassignment must be considered before attributing activity.

## Safety and limits

- No packet capture, payload inspection, credential collection or remote scanning.
- No firewall changes, traffic blocking, process termination or VPN disruption.
- No automatic attribution of a person or organization to an IP address.
- Snapshot only; not a persistent IDS/IPS or a replacement for Zeek, Suricata,
  an EDR, or a properly configured network sensor.
- Missing permissions and kernel/platform differences can reduce visibility.

All findings are review prompts. Preserve the original JSON report and correlate
it with independent evidence before taking containment action.
