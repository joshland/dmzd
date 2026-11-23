# Contract: pairing two dmzd-webbs on one link

**Status:** built (the protocol, the page and the console dialog; not yet run between two machines on a rig). Component spec: [../spec/webbs.md](../spec/webbs.md) R-WEB-19 to R-WEB-24. Decision: [Q-WEB-1](../decision/Q-WEB-1.md). Design: [../design/webbs-form.md](../dev/design/webbs-form.md).

## 1. Parties and direction

Two `dmzd-webbs` programs (the **driver**, whose admin sets up both nodes, and the **peer**) on one layer-2 link, both started by an admin on a box with no configuration yet. Either may be the driver; the one whose page or console starts the pairing is. There is no other party: the pairing channel is not the page, not the API and not `dmzd`.

| Step | Direction | What |
|---|---|---|
| search | driver → link | one UDP datagram to `ff02::1` on the chosen interface, port 8445; the peer answers the sender |
| hello | driver → peer | `POST /pair/hello` |
| auth | driver → peer | `POST /pair/auth` (the proof) |
| info | driver → peer | `GET /pair/info` (the peer's name and NICs) |
| draft | driver → peer | `POST /pair/draft` (the peer's own `gateway.yml`) |

## 2. Transport and authority

- **Search:** UDP over IPv6 link-local, on the interface(s) the admin chose at start-up (R-WEB-14); nothing is sent on an interface that was not chosen, and an answer from a non-link-local address is ignored. The peer answers at most once per 50 ms.
- **Pairing:** TLS 1.3 to port 8445 on the peer's link-local address (`fe80::…%iface`), with the self-signed certificate of its state folder (R-WEB-11). The chain is **not** checked; the SHA-256 of the leaf is, in two ways: the proof is bound to it (§3), and after the pairing every call is pinned to it.
- **Authority:** holding the **peer's pairing code**. It is a code of eight characters like the login code (R-WEB-2) but a different one, printed on the peer's console and shown on its page, and it works once. It is typed by the driver's admin, never sent: the driver sends a keyed hash. The token that the pairing returns (`Authorization: Bearer`, 32 random bytes, hex) is the key to `info` and `draft`.
- The pairing channel is a second listener of the program. It is up only when the admin chose a network interface at the menu (or gave `--pair IFACE`); with loopback chosen there is no pairing.

## 3. Messages

All bodies are JSON, at most 256 KiB.

**Search.** Probe `{"v":1,"probe":"dmzd-webbs-probe"}`. Answer `{"v":1,"name":<host name>,"port":8445,"fp":<SHA-256 of the certificate, hex>}`. No secret, no address (the sender's address is the peer's). A name is cut to letters, digits, `-` and `.` (at most 63) before it is shown.

**Hello.** `{"v":1,"cn":<client nonce, 16 bytes hex>}` → `{"v":1,"sn":<server nonce, 16 bytes hex>}`. The server keeps `(remote address, cn, sn)` for one minute.

**Auth.** `{"v":1,"cn","sn","name","client_fp","proof"}` where

```
proof = HMAC-SHA256( key = the peer's pairing code (lower case),
                     msg = "dmzd-webbs-pair-v1|c|" server_fp "|" client_fp "|" cn "|" sn )
```

`server_fp` is the fingerprint of the certificate **of the connection the proof is sent on**, as the driver saw it. The peer computes the same with **its own** certificate's fingerprint, so a machine that terminates TLS in the middle and relays presents a different certificate: the two disagree and the proof fails, even with the right code. Success answers `{"v":1,"proof":<HMAC over "|s|" instead of "|c|">,"token","info":{"name","version","NICs":[{name,mac,carrier}]}}`. The driver checks the peer's proof (it proves the peer holds the code too) before it trusts anything. A refusal answers 403 `{"error":"wrong code","left":N}`.

**Info.** `GET /pair/info` → the peer's `info` again (a cable may have been plugged in).

**Draft.** `{"yaml":"…"}` → `{"path":"…"}` (200), or `{"error","messages":[…]}` (422 when the draft does not validate on the peer, 500 when it cannot write). The peer validates with the core validator again and writes the file as the page does (R-WEB-7): mode 0640, a temporary file and a rename, the older file copied to `gateway.yml.previous`.

## 4. Semantics

- **The code is used up** by the first right proof; a second pairing needs a new run. A nonce works once, right or wrong, and for one minute.
- **Wrong codes:** counted per remote address. After `PairTries` (3) wrong codes that address is refused for `PairLockout` (5 minutes), including with the right code. After `PairBudget` (12) wrong codes from anywhere pairing is switched off for the run (the page, the console and the rest of the program go on). A refusal tells the driver how many tries are left.
- **Consent:** holding the peer's code is the consent for the driver to write the peer's `gateway.yml`. The peer's console is not asked again; it reports the save (`Saved the draft sent by <name>`) and offers the install as after a save of its own page.
- **Order of a save:** the driver sends the peer its draft first; only when the peer has saved does the driver write its own file. A failure at the peer leaves both nodes as they were.
- **What the peer's draft holds:** its own addresses and NICs, the shared values once, the opposite role, and as its peer addresses the driver's own (R-WEB-22). The driver cannot make the peer take an invalid file: the peer validates.

## 5. Failure behaviour

- **No answer to the search:** an empty list and a line saying so; the admin starts the peer and searches again.
- **A peer that goes away after the pairing:** the next call fails with "cannot reach the peer"; the page shows it and writes nothing. The pairing is not forgotten: the peer coming back at the same address and certificate works again.
- **A different certificate at the paired address:** the call fails (the pin); nothing is sent.
- **A peer that announced one certificate and presented another:** the pairing is dropped ("not the one it announced").
- **The interface has no link-local address, or port 8445 is taken:** pairing is not offered; the console and the page say why; the form works as it did before.
- **Nothing in the pairing channel can stop the program.** Every failure is a message.

## 6. Versioning

`v` is 1 in every message. A peer that sees another `v` refuses the hello (400). A new version has a new `v` and the proof's message names it (`dmzd-webbs-pair-v1`), so two versions never produce the same proof.

## 7. Tests

`TestProof_RWEB20_BoundToTheCodeTheCertificateAndTheNonces`, `TestPair_RWEB20_RightCodePairsAndUsesItUp`, `TestPair_RWEB20_WrongCodesAreCountedAndNeverStopTheServer`, `TestPair_RWEB20_BudgetSwitchesPairingOffNotTheServer`, `TestPair_RWEB20_ARelayWithItsOwnCertificateCannotPair`, `TestPair_RWEB20_ANonceWorksOnce`, `TestPair_RWEB21_DraftNeedsTheTokenAndValidates`, `TestPair_RWEB21_APinnedLinkRefusesAnotherCertificate`, `TestPair_RWEB21_AnnouncedCertificateMustMatch`, `TestFlow_Pair_RWEB21_PageAndConsoleShareThePairing`, `TestConsolePair_RWEB21`, `TestFlow_Pair_RWEB22_BothNodesAreDraftedFromOnePost`, `TestFlow_Pair_RWEB22_SharedWANAndIPv6`, `TestFlow_Pair_RWEB23_SaveWritesBothAndTheCrossChecksHoldIt`, `TestFlow_Pair_RWEB24_APeerThatCannotBeReachedLeavesBothUnsaved`, `TestDiscover_RWEB19_FindsAPeerOnTheLink` (a real link-local interface; it skips without one), `TestCleanName_RWEB19`.
