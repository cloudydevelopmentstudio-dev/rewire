# rewire

A network capture analyser. Give it a `.pcap` or `.pcapng` file and it rebuilds the conversations inside: who talked to whom, which names were looked up, which pages were requested, which servers were contacted over TLS, and what in there should worry you.

Rust, standard library only.

---

## What problem it solves

A capture is thousands of disconnected packets, out of order and retransmitted. Answering "what did this machine do?" means putting TCP streams back together first:

```
pcap / pcapng ──▶ Ethernet, VLAN ──▶ IPv4 / IPv6 ──▶ TCP / UDP ──▶ reassembly ──▶ DNS, HTTP, TLS
```

## Features

| | |
|---|---|
| **TCP reassembly** | Out of order, duplicated and overlapping segments, sequence number wraparound, bounded memory per stream. |
| **DNS** | Queries and answers, with a warning on names typical of DNS tunnelling. |
| **HTTP** | Request line and host; flags credentials and cookies sent without encryption. |
| **TLS** | Server name (SNI) and highest version offered, without decrypting anything. |
| **Scan detection** | Sources opening many different ports or hosts. |
| **Follow stream** | The two directions of any conversation as text. |
| **Safe output** | Bytes from the network are never printed raw to your terminal. |

## Usage

```bash
cargo build --release
rewire capture.pcap              # summary and warnings
rewire capture.pcap flows        # one line per conversation
rewire capture.pcap follow 3     # both sides of conversation 3
```

## Tested

- Captures built byte by byte, so every expected value is exact.
- **Reassembly fuzzing:** random data cut into random segments, shuffled, duplicated and overlapped must come out identical. Measured run: **200,000 rounds, no difference.**
- **Damaged captures:** random bytes changed and files truncated. Measured run: **4 million inputs, no panic.**

```bash
cargo test --release
FUZZ_ROUNDS=200000 cargo test --release
```

## Known limits

- Ethernet captures only; IP fragments are skipped.
- Only the first HTTP request of a connection is summarised.
- A TLS hello split across more than the reassembled bytes is not decoded.
- pcapng timestamps are read as microseconds, the usual default.

Capture and analyse only traffic you are authorised to see.

## License

MIT, see [LICENSE](LICENSE).
