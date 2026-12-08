# SMB Relay Notes

Field notes on NTLM capture and relay from twelve years of internal engagements, most of them inside active directory estates at telecom scale. The core observation that drives this whole repo: relay is the highest signal-to-noise post-initial-access primitive we have. One poisoner, one relay target with signing off, and you own a host without ever touching a cracking rig or generating the kind of log noise that gets an engagement cut short.

## Where relay actually fails (and where it works anyway)

The textbook failure mode everyone knows: SMB signing enforced everywhere, relay dies. What people underweight is how rarely that is actually true across a full estate. On a 40,000-host telco LAN I sampled last year, the GPO said signing was required, but three OU trees were exempted for legacy scanner appliances and one of those exemptions propagated to 900 workstations via a mislinked GPO. The lesson is that signing posture is a per-host fact, not a domain fact. Build your target list from measurement, not from the client's answer to "is signing enabled?"

The second failure mode is the opposite one: the relay works technically, but you relayed to a host that matters. Signing-enabled-but-not-required is the default on workstations, which means nearly every workstation is relayable, which means nearly every junior consultant relays to a random workstation and calls it a finding. Relaying a domain user onto a workstation they already had credentials for is not a finding. The relay only becomes a finding when the relayed identity gets you something that identity could not reach directly: local admin elsewhere, a delegation primitive, ADCS enrollment rights.

## Coercion versus passive capture

Poisoning LLMNR and NBT-NS with Responder is the classic opener and still works, but on mature estates the SOC has LLMNR monitoring deployed and your listener lights up their dashboard within minutes. That is not always bad - demonstrating detection is part of the deliverable - but you should choose it deliberately. Coercion gives you control that poisoning never will: PetitPotam, PrinterBug and DFSCoerce let you name the authenticating account and the timing. If you have any authenticated foothold at all, coercion of a machine account into your relay listener is the higher-quality path, because machine- account relays chain into RBCD and shadow credentials, which chain into the domain.

The decision logic I teach: anonymous position, no foothold, run passive Responder first and let the backup agents come to you. Authenticated foothold of any kind, skip poisoning entirely and coerce. Backup and AV service accounts (Veeam, Commvault, the antivirus push service) authenticate to arbitrary hosts with privileged credentials by design, and they are the gift that keeps the relay table fed.

## Host selection and the signing sweep

Run `nxc smb <cidr> --gen-relay-list relay.txt` early, then verify a sample against the registry value `RequireSecuritySignature` rather than trusting one tool's parsing. Cross- check the GPO path too, because the remediation conversation is different when signing is off by GPO exemption versus off because the host is unmanaged. A host with signing not required but SMB1 disabled andNTLMv1 answered is a different conversation again - note which NTLM dialect the listener negotiated, because NTLMv1 capture on a 2026 estate is its own critical finding regardless of what you relay.

HTTP endpoints are underrated relay targets. ADCS web enrollment, the Exchange EWS virtual directory and various vendor admin portals accept NTLM and frequently run without extended protection. Relaying a coerced machine account into the ADCS HTTP endpoint with a template that permits SAN specification (Machine or User enrollment rights on the usual vulnerable templates) gets you a certificate for domain admin without ever completing an SMB handshake. On telco estates I have found the internal PKI web enrollment reachable from every user VLAN, which collapses the whole chain to two steps.

## Opsec and the SOC conversation

Relaying during the nightly backup window is how you get caught by correlation before you get caught by EDR: the SOC sees machine accounts authenticating to odd destinations at exactly the time they always authenticate, and the anomaly is your destination, not your method. Run coercion and relay during business hours at human pacing, one target at a time, and document every relayed authentication with source account, target host, timestamp and what it yielded. That evidence pack is what turns "we ran some tools" into a finding the client can reproduce.

## Remediation that actually holds

The fix list is short and the discipline is in enforcement, not awareness: SMB signing required via GPO with an exception register, NTLM auditing (event 8004 and 8005 in the Microsoft-Windows-NTLM/Operational log) with a stated removal date, extended protection on every NTLM-speaking HTTP endpoint, and coercion-relevant patches current on DCs and print servers. I have watched clients "fix relay" by turning off LLMNR while leaving coercion paths fully intact - the finding simply came back through PetitPotam the next quarter.

Scope and authorization. Every technique in these notes assumes a signed engagement letter, an agreed test window and an explicit carve-out for anything that could disrupt authentication services. NTLM relay touches domain trust itself; if the ROE does not say in writing that coercing machine accounts is permitted, it is not.