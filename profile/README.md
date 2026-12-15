# PLDS Research

PLDS Research is the engineering publication of AS214507, a small network
operator in Latvia run by SIA "Pūces datorsistēmas". The engineers who operate
the network write about their own work: how it is built, what breaks, what we
measured and what we learned along the way.

## What we work on

- **Operating AS214507.** A small distributed autonomous system with BGP on
  Linux (BIRD) and MikroTik RouterOS, transit, Internet Exchange peering and
  remote peering.
- **Network engineering research and field notes.** Routing policy, BGP
  behaviour seen in production, failure analysis, monitoring of older network
  equipment and reproducible lab experiments. Lab results, production
  observations and assumptions are kept apart.
- **Upstream reports.** When we find a defect in software we depend on, we
  report it to the upstream project or the distribution with what we
  observed and, where we have one, a reproducer.
- **Internet history.** Investigations of how Latvian networks reached the
  Internet, based on public registry and routing data.
- **Education.** Networking Essentials, a free series about computer networks,
  network engineering and how the Internet works:
  [English](https://blog.as214507.eu/networking-essentials/) ·
  [Latviski](https://blog.as214507.lv/networking-essentials/).

## Links

- Research blog: [English](https://blog.as214507.eu/) · [Latviski](https://blog.as214507.lv/)
- Network: [as214507.eu](https://as214507.eu/) · [as214507.lv](https://as214507.lv/)
- Looking Glass: [lg.as214507.eu](https://lg.as214507.eu/)
- PeeringDB: [AS214507](https://www.peeringdb.com/net/41361)
- Company: [plds.lv](https://plds.lv/)
- Contact: info@plds.lv

## Repositories

Repositories published here hold material that readers can use directly:
tools we run ourselves and reproducible lab environments for our articles.
Each states its own licence and links to the articles it belongs to in
English and Latvian. Labs simulate public networks with documentation address
ranges and never touch the production network.

- [mikrotik-monitoring](https://github.com/plds-research/mikrotik-monitoring):
  a Prometheus exporter for RouterOS 7 over read-only SSH (experimental).

## Signed commits and releases

Commits, release tags and release checksum files in this organisation are
signed with the OpenPGP key of PLDS Research, which is certified by the PLDS
Root Authority key.

Checking a signature answers two separate questions:

1. **Is the Root Authority key genuine?** This is a matter of trust, not
   cryptography. This page and the key files in this repository come from the
   same place, so comparing them with each other proves nothing if that place
   is compromised. Compare the Root Authority fingerprint with a source you
   trust independently of GitHub, for example
   [as214507.eu/contacts](https://as214507.eu/contacts/#verify-releases) or a
   fingerprint you received from us directly.
2. **Did the Root Authority certify the PLDS Research key?** This is
   cryptography: `gpg --check-sigs` must show a valid signature (`sig!`) by the
   Root Authority on the PLDS Research key. It proves only that the Root
   Authority key made that signature; whether that means anything depends on
   the first question.

| Key | Fingerprint |
|---|---|
| PLDS Root Authority `<root@plds.lv>` | `CA6C A0B5 7148 A292 895B  8299 3C56 5145 21AE 51F5` |
| PLDS Research `<research@plds.lv>` | `705C 27A8 25DD 3B2A 294C  DFAB BE84 7604 FAC8 25A7` |

The public keys are in
[`openpgp/`](https://github.com/plds-research/.github/tree/main/openpgp).
They are for signatures only; do not use them to encrypt mail to us.

```sh
gpg --import plds-root.asc plds-research.asc
gpg --fingerprint root@plds.lv        # 1: compare with an independent source
gpg --fingerprint research@plds.lv
gpg --check-sigs research@plds.lv     # 2: sig! by PLDS Root Authority
gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c SHA256SUMS
git tag -v v0.1.0                     # in a clone
```

The profile text is licensed under CC BY 4.0.
