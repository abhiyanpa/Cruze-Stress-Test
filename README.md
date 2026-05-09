# Cruze Flood

**Cruze Flood** is a high-performance network diagnostic and load-testing utility designed for system administrators and security researchers to benchmark and stress-test their network infrastructure. It supports multiple testing methods including high-speed TCP and UDP packet generation.

> **⚠️ Disclaimer:** This tool is strictly for educational purposes and authorized security/load testing. It is designed to be used ONLY on networks, servers, and systems for which you have explicit, authorized permission to test. The author is not responsible for any misuse, damage, or illegal activities caused by this tool. Do not use this tool against any third-party services or infrastructure you do not own.

## Features
- High-speed TCP and UDP packet generation.
- Multi-threaded execution for maximum throughput and benchmarking.
- Configurable packet limits, connection counts, and duration.
- Written in Java (with a C variant included for low-level socket testing).

## Requirements
- Java Development Kit (JDK) 8 or higher
- GCC (for the C version)

## Usage

### Java Version
Compile the Java files:
```bash
javac *.java
```

Run the application (replace arguments with your specific testing parameters):
```bash
java Main <IP> <PORT> <METHOD> <THREADS> <TIMEOUT>
```

### C Version
Compile the C utility:
```bash
gcc cruze-flood.c -o cruze-flood -pthread
```

Run the utility:
```bash
./cruze-flood <IP> <PORT> <THREADS> <TIME>
```

---
*Created for network research and capacity planning.*
