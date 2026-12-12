// rewire: reads a packet capture and explains the conversations inside it.
//
//   pcap / pcapng ──► Ethernet ──► IPv4 / IPv6 ──► TCP / UDP ──► DNS, HTTP, TLS hello
//                                                     │
//                                                     └─ streams are reassembled before parsing
//
// Every length in a capture is attacker controlled: all reads are bounds checked.

pub mod analyze;
pub mod capture;
pub mod packet;
pub mod protocols;
pub mod stream;
