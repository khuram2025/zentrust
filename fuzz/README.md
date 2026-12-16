# Fuzzing

Coverage-guided fuzzing (libFuzzer through `cargo-fuzz`) of every parser
that reads bytes ZenTrust does not control. Threat model T13.

| Target | What it feeds | Who controls the input |
| --- | --- | --- |
| `stun` | STUN requests and responses | anyone on the internet (edge), the path (node) |
| `wire_frames` | frame classification, relay frames and tokens, sealed discovery frames, keys | anyone who can reach the WireGuard port or the relay |
| `packet_filter` | sequences of overlay packets in both directions, with and without access lists | peers on the mesh |
| `dns` | the node's private DNS (UDP payloads and whole IPv4 packets) | processes on the device, peers |
| `control_messages` | control channel, enrolment, network map, update manifest and network lock JSON, version strings | the controller, the device |
| `webauthn` | CBOR, authenticator data and whole passkey assertions | browsers |
| `id_token` | ID tokens and key sets | the identity provider, the network path to it |
| `saml_response` | the XML reader, exclusive canonicalization and whole SAML responses | browsers (posted to the ACS) |
| `policy_text` | prefixes, ports and selectors | administrators and API tokens |

Each target also checks a property, not only "no panic": nothing made of
fuzz bytes passes a signature check, an empty filter denies everything,
printed prefixes and ports parse back to themselves, and so on.

Parsers that are private to their module (discovery message bodies,
router port-mapping answers) have random-input tests next to them in the
normal test suite instead.

## Running

Needs a nightly compiler and `cargo-fuzz`:

```sh
rustup toolchain install nightly --profile minimal
cargo +nightly install cargo-fuzz --locked
cd fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run -O packet_filter -- -max_total_time=300
```

A crash leaves its input in `fuzz/artifacts/<target>/`; replay it with
`cargo +nightly fuzz run -O <target> <file>`, fix the code, and add the
input as a unit test next to the parser.

CI (`.github/workflows/fuzz.yml`) runs every target for one minute on
each pull request that touches Rust code, and for ten minutes every night.
