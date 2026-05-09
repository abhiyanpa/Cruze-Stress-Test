# 🛡️ Cruze Stress-Test v2.4 🚀
### *High-Performance Networking Research & L4 Analysis Engine*

Cruze Stress-Test is an advanced, multi-threaded C application designed for high-volume network infrastructure analysis. It leverages kernel-level optimizations to push the boundaries of Layer 4 packet generation on Linux systems.

---

> [!IMPORTANT]  
> **Legal Disclaimer**: This tool is for authorized security research and educational purposes ONLY. Unauthorized use against third-party infrastructure is strictly prohibited. The developer assumes no liability for misuse.

---

## 💎 Key Innovations

| Feature | Description |
| :--- | :--- |
| **🚀 kernel-Level Speed** | Utilizes `sendmmsg()` for zero-copy packet batching, bypassing standard socket bottlenecks. |
| **🧠 CMWC4096 RNG** | Implementation of the *Complementary Multiply-With-Carry* algorithm (Period ~2^131086) for ultra-fast entropy. |
| **🎯 CPU Affinity** | Automatically pins worker threads to specific CPU cores to minimize cache misses and context switches. |
| **🎭 OS Fingerprinting** | Realistic TCP SYN options (MSS, SACK, WS, Timestamps) to simulate authentic Linux/Windows stacks. |
| **⚡ Volumetric Power** | Capable of saturating **10 Gbps+** links using standard NIC hardware offloading. |

---

## 🛠️ Performance Profile

*   **Bandwidth Capacity**: Up to 12.5 Gbps (Hardware dependent)
*   **Packet Rate**: Exceeds 1.5 Million PPS (Packets Per Second)
*   **Protocol Support**: Optimized UDP and TCP (Handshake & Data)

---

## 📖 Methodology & Usage

### ⚙️ Build Instructions
The project utilizes Link-Time Optimization (LTO) and native machine architecture flags for maximum efficiency:
```bash
gcc -O3 -pthread -march=native -flto -o cruze_stress cruze-stress.c
```

### 🏃 Execution
```bash
sudo ./cruze_stress <target_ip> <port> <threads> <packet_size> <duration> <method>
```

#### **Available Research Methods:**
- `udp_rand`: Full L3 header randomization (IP/Port).
- `syn_rand`: Advanced SYN backlog analysis with OS fingerprinting.
- `udp_plain`: Maximum volumetric throughput (Standard Sockets).
- `tcp_plain`: Application-layer connection stress testing.
- `both`: Hybrid randomized L3/L4 analysis.

---

## 📝 Technical Features
- **Header Randomization**: Full randomization of source IP addresses using public routable IPv4 ranges.
- **Stateful Heartbeat**: Integrated "Pulse" mechanism to analyze stateful firewall behavior during high-load scenarios.
- **Precision Logging**: Real-time per-protocol statistics (Packets/s) and aggregate totals.

---
**Developed by errcruze** | *Pioneering High-Performance Network Research*
