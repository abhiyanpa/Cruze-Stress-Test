# Cruze Stress-Test v2.4 - High-Performance Networking Research Tool

Cruze Stress-Test is an advanced, multi-threaded C application designed for network infrastructure load balancing analysis and L4 protocol research. It demonstrates high-efficiency packet generation using both standard and raw sockets, optimized for Linux environments.

## ⚠️ Legal Disclaimer
**This tool is for educational purposes and authorized security testing only.** 
The author (errcruze) is not responsible for any misuse or damage caused by this program. Users must have explicit permission from the target infrastructure owner before conducting any tests. Use responsibly and in accordance with local and international laws.

## 🚀 Technical Highlights
- **Engine**: Written in pure C for maximum throughput.
- **Optimization**: Uses `sendmmsg()` for kernel-level packet batching and `pthread_setaffinity_np` for CPU core pinning.
- **Entropy**: Implemented a **CMWC4096** (Complementary Multiply-With-Carry) PRNG for high-speed, high-entropy data generation.
- **Realism**: TCP SYN packets include realistic OS fingerprints (MSS, SACK, WS, Timestamps) to simulate authentic connection attempts.
- **Versatility**: Supports 5 distinct methods including L3 Header Randomization, SYN Backlog analysis, and high-bandwidth UDP volumetric tests.

## 🛠️ Build Instructions
```bash
# Optimized compilation
gcc -O3 -pthread -march=native -flto -o cruze_flood cruze-stress.c
```

## 📖 Usage
```bash
sudo ./cruze_flood <target_ip> <port> <threads> <packet_size> <duration> <method>
```
*Methods: `udp_plain`, `tcp_plain`, `udp_rand`, `syn_rand`, `both`*

## 📝 Features
- **L3 Header Randomization**: Fully randomized public IPv4 source addresses for routing analysis.
- **Volumetric Performance**: Capable of hitting 10 Gbps+ on supported hardware.
- **High-Performance Architecture**: Native C implementation optimized for massive L4 throughput.
