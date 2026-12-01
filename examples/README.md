# Example programs

Complete Programmable Flow Protection programs that you can upload as they are, or use as a starting point for your own. Each program is explained in the [Cloudflare Developer Documentation](https://developers.cloudflare.com/ddos-protection/advanced-ddos-systems/programmable-flow-protection/examples/).

| Program | What it shows | Features required |
| --- | --- | --- |
| [`header_validation.c`](header_validation.c) | Parse and validate a custom application header, and tag drops for Network Analytics. | None |
| [`rate_limit.c`](rate_limit.c) | Fixed-window rate limit per source IP. | Source IP state |
| [`flow_handshake.c`](flow_handshake.c) | Require each flow to start with a handshake message. | Flow state |
| [`challenge_response.c`](challenge_response.c) | Verify source IPs with a challenge-response exchange. | Challenges, source IP state |
| [`parameter_map_policy.c`](parameter_map_policy.c) | Apply per-source-IP policies that you manage through the API. | Parameter maps |

Features other than the base program are enabled per account. To enable them, contact your account team.

## Build and verify

The examples compile with the same flags that Cloudflare uses when you upload a program, then run through [`pfp-verifier`](../pfp-verifier/). A program that passes here passes the same compiler and verifier checks at upload. Upload also checks the program against the [limits](https://developers.cloudflare.com/ddos-protection/advanced-ddos-systems/programmable-flow-protection/reference/limits/).

Requirements:

- `clang` with the BPF target. Cloudflare compiles programs with `clang` 18, so use the same version to get the same instruction counts. On macOS, Apple clang does not include the BPF target. Install LLVM instead, for example with `brew install llvm@18`.
- A Rust toolchain, to build `pfp-verifier`.

```sh
make                 # compile every example and run pfp-verifier on it
```

On macOS with Homebrew LLVM:

```sh
make CLANG="$(brew --prefix llvm@18)/bin/clang"
```

For each program, the output shows the number of instructions and the size of the object file. To build and verify your own program, copy it into this directory and run `make`.

Passing verification does not mean that a program behaves as intended. Before a program mitigates live traffic, test it with the PCAP debug endpoint and with a rule in monitoring mode. For details, refer to [Test programs](https://developers.cloudflare.com/ddos-protection/advanced-ddos-systems/programmable-flow-protection/test-programs/).
